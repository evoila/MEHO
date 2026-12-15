# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.settings`.

The validator under test is the async-DSN guard on
:attr:`Settings.database_url` (T27 review iteration 1, M2): ADR 0004
mandates that every database I/O path off the request hot loop is
``await``-able, so a sync DSN like ``postgresql://`` or ``sqlite:///``
must fail at :class:`Settings` construction time rather than silently
landing as the engine URL and blocking the FastAPI event loop on the
first DB checkout.

The tests below cover both halves of the contract:

* Accepted async schemes (``postgresql+asyncpg://`` and
  ``sqlite+aiosqlite://``) construct successfully.
* Sync schemes raise :class:`ValueError` with the supported-schemes
  message (so the operator can fix ``DATABASE_URL`` from the error
  text alone).

A second batch (#964 M2) covers env-var hygiene at ingest for the
three Vault-rendered UI knobs: trailing-newline values must be
stripped by :func:`get_settings` so downstream Fernet /
``client_secret_basic`` consumers see the operator's intended value.
"""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from meho_backplane.settings import (
    RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES,
    Settings,
    get_settings,
)


def _settings_kwargs(database_url: str) -> dict[str, object]:
    """Return the minimum kwargs needed to construct :class:`Settings`.

    Only ``database_url`` varies across tests; the rest are fixed at
    valid sentinels so the construction failure (when it happens) is
    unambiguously the validator under test.
    """
    return {
        "keycloak_issuer_url": "https://keycloak.test/realms/meho",
        "keycloak_audience": "meho-backplane",
        "vault_addr": "https://vault.test",
        "database_url": database_url,
    }


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+asyncpg://meho:secret@db.test:5432/meho",
        "sqlite+aiosqlite:///:memory:",
        "sqlite+aiosqlite:///tmp/test.db",
    ],
)
def test_database_url_accepts_async_drivers(url: str) -> None:
    """Both supported async schemes construct without raising."""
    settings = Settings(**_settings_kwargs(url))  # type: ignore[arg-type]
    assert settings.database_url == url


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://meho:secret@db.test:5432/meho",
        "postgresql+psycopg2://meho:secret@db.test:5432/meho",
        "postgres://meho:secret@db.test:5432/meho",
        "sqlite:///:memory:",
        "mysql://meho:secret@db.test/meho",
    ],
)
def test_database_url_rejects_sync_or_unsupported_drivers(url: str) -> None:
    """Sync DSNs and unsupported schemes raise with the supported-schemes message.

    The error message must name the supported schemes so the operator
    can fix ``DATABASE_URL`` from the error text alone — without
    grepping the codebase or hunting for ADR 0004. The assertion below
    pins both supported scheme prefixes literally.
    """
    with pytest.raises(ValidationError) as exc_info:
        Settings(**_settings_kwargs(url))  # type: ignore[arg-type]
    message = str(exc_info.value)
    assert "postgresql+asyncpg://" in message
    assert "sqlite+aiosqlite://" in message


# ---------------------------------------------------------------------------
# #964 M2 — Vault-rendered env vars stripped at ingest
# ---------------------------------------------------------------------------


def test_get_settings_strips_trailing_newline_from_ui_env_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Trailing-newline env-var values are stripped by :func:`get_settings`.

    Regression for #964 M2. Vault-rendering chains (Vault Agent
    templates, ``vault kv get -field`` default mode) commonly emit
    secret values with a trailing ``\\n``. The non-empty check at the
    consumer site passes, but downstream surfaces reject the padded
    value:

    * ``client_secret_basic`` token-endpoint auth -- Keycloak returns
      ``invalid_client`` on a credential with a trailing newline.
    * ``Fernet(key.encode("ascii"))`` -- raises ``binascii.Error`` on
      the padded base64 string.

    Stripping at ingest in ``get_settings`` is the single seam every
    consumer flows through, so the downstream errors above become
    unreachable from Vault-shaped misconfig.
    """
    fernet_key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    # Trailing newline on each of the three UI knobs the task scopes.
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web\n")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "s3cr3t\n")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", f"{fernet_key}\n")
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.ui_keycloak_client_id == "meho-web"
        assert settings.ui_keycloak_client_secret.get_secret_value() == "s3cr3t"
        assert settings.ui_session_encryption_key.get_secret_value() == fernet_key
        # Fernet construction round-trip proves the stripped key is the
        # 32-byte URL-safe base64 shape ``Fernet`` accepts -- the failure
        # mode this guard prevents in production.
        Fernet(settings.ui_session_encryption_key.get_secret_value().encode("ascii"))
    finally:
        get_settings.cache_clear()


def test_get_settings_preserves_empty_string_default_for_unset_ui_env_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Strip is a no-op for unset env vars; the empty-string default flows through.

    Sanity check: the strip change must not regress the unset-default
    path. An empty default ``""`` stays ``""`` after ``.strip()``;
    the downstream ``_ensure_client_configured`` guard in
    :mod:`meho_backplane.ui.auth.flow` (and the BFF route 503 mapping)
    continues to fire on the genuine "operator never rendered the
    credentials" case.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.delenv("UI_KEYCLOAK_CLIENT_ID", raising=False)
    monkeypatch.delenv("UI_KEYCLOAK_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("UI_SESSION_ENCRYPTION_KEY", raising=False)
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.ui_keycloak_client_id == ""
        assert settings.ui_keycloak_client_secret.get_secret_value() == ""
        assert settings.ui_session_encryption_key.get_secret_value() == ""
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# The console's Keycloak client secret and session key never print
# ---------------------------------------------------------------------------


def _console_login_sentinels() -> tuple[str, str]:
    """Two made-up values, built at run time so no file holds one."""
    run = uuid.uuid4().hex[:8]
    return "-".join(("console", "client", "sentinel", run)), "-".join(
        ("console", "session", "sentinel", run)
    )


def test_console_login_secrets_never_print_from_the_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``repr``, ``str`` and the JSON dump of the settings hide both values.

    The session key decrypts every OAuth token in ``web_session``, and the
    client secret signs the console in at Keycloak. Neither may show where
    the settings are printed: a log line, an error, a debug dump.
    """
    client_value, session_value = _console_login_sentinels()
    _base_env(monkeypatch)
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", client_value)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", session_value)
    get_settings.cache_clear()
    try:
        settings = get_settings()
        for shown in (repr(settings), str(settings), settings.model_dump_json()):
            assert client_value not in shown
            assert session_value not in shown
        assert str(settings.ui_keycloak_client_secret) == "**********"
        assert str(settings.ui_session_encryption_key) == "**********"
        assert settings.ui_keycloak_client_secret.get_secret_value() == client_value
        assert settings.ui_session_encryption_key.get_secret_value() == session_value
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# G8.2-T2 (#1010) — MCP_REQUIRE_SESSION_ID env knob
# ---------------------------------------------------------------------------


def _base_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the chassis-required env vars so ``get_settings()`` constructs."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")


def test_mcp_require_session_id_defaults_false_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``MCP_REQUIRE_SESSION_ID`` → ``False`` (sessions optional)."""
    _base_env(monkeypatch)
    monkeypatch.delenv("MCP_REQUIRE_SESSION_ID", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().mcp_require_session_id is False
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("raw", ["1", "true", "yes", "on", "TRUE", "On"])
def test_mcp_require_session_id_truthy_spellings(
    monkeypatch: pytest.MonkeyPatch,
    raw: str,
) -> None:
    """Canonical truthy spellings flip the knob to ``True`` via ``parse_bool_env``."""
    _base_env(monkeypatch)
    monkeypatch.setenv("MCP_REQUIRE_SESSION_ID", raw)
    get_settings.cache_clear()
    try:
        assert get_settings().mcp_require_session_id is True
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("raw", ["0", "false", "no", "off", "disabled", ""])
def test_mcp_require_session_id_non_truthy_stays_false(
    monkeypatch: pytest.MonkeyPatch,
    raw: str,
) -> None:
    """Anything outside the accept-list (incl. typos / empty) stays ``False``."""
    _base_env(monkeypatch)
    monkeypatch.setenv("MCP_REQUIRE_SESSION_ID", raw)
    get_settings.cache_clear()
    try:
        assert get_settings().mcp_require_session_id is False
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #2277 — VAULT_ADDR optional for a Vault-free (gsm) install
# ---------------------------------------------------------------------------


def test_vault_addr_defaults_to_none_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A GSM-backend install sets no ``VAULT_ADDR`` → ``vault_addr is None``.

    ``get_settings()`` must construct cleanly (no ``KeyError``,
    no ``HttpUrl`` validation error) so the app lifespan boots
    Vault-free.
    """
    _base_env(monkeypatch)
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().vault_addr is None
    finally:
        get_settings.cache_clear()


def test_vault_addr_blank_env_coerces_to_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A blank ``VAULT_ADDR`` (the configmap's ``""`` for a gsm deploy) → ``None``.

    The Helm configmap now omits the key for a gsm install, but an
    explicit empty string must still coerce to ``None`` rather than
    tripping ``HttpUrl`` validation — belt-and-suspenders with the
    chart guard.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("VAULT_ADDR", "")
    get_settings.cache_clear()
    try:
        assert get_settings().vault_addr is None
    finally:
        get_settings.cache_clear()


def test_vault_addr_set_env_is_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Vault install with ``VAULT_ADDR`` set is unchanged — value flows through."""
    _base_env(monkeypatch)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example")
    get_settings.cache_clear()
    try:
        assert str(get_settings().vault_addr).startswith("https://vault.example")
    finally:
        get_settings.cache_clear()


def test_checks_notify_suppression_window_defaults_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``CHECKS_NOTIFY_SUPPRESSION_WINDOW_MINUTES`` → the 30-minute default."""
    _base_env(monkeypatch)
    monkeypatch.delenv("CHECKS_NOTIFY_SUPPRESSION_WINDOW_MINUTES", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().checks_notify_suppression_window_minutes == 30
    finally:
        get_settings.cache_clear()


def test_checks_notify_suppression_window_env_override_takes_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``CHECKS_NOTIFY_SUPPRESSION_WINDOW_MINUTES`` flows through ``get_settings()``.

    The #2732 acceptance criterion, and the `Settings` trap it exists
    for: `Settings` is a plain pydantic ``BaseModel``, not
    ``BaseSettings`` — ``get_settings()`` hand-maps every env var, so a
    field declared without its mapping would be silently inert and the
    documented operator knob a no-op. A full round-trip (env in, value
    out) is the only shape that catches the missing mapping.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("CHECKS_NOTIFY_SUPPRESSION_WINDOW_MINUTES", "0")
    get_settings.cache_clear()
    try:
        assert get_settings().checks_notify_suppression_window_minutes == 0
    finally:
        get_settings.cache_clear()


def test_sensor_runner_stall_after_ticks_defaults_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``SENSOR_RUNNER_STALL_AFTER_TICKS`` → the 6-tick default (#2763)."""
    _base_env(monkeypatch)
    monkeypatch.delenv("SENSOR_RUNNER_STALL_AFTER_TICKS", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().sensor_runner_stall_after_ticks == 6
    finally:
        get_settings.cache_clear()


def test_sensor_runner_stall_after_ticks_env_override_takes_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``SENSOR_RUNNER_STALL_AFTER_TICKS`` flows through ``get_settings()``.

    The same inert-mapping trap the suppression-window round-trip pins:
    ``Settings`` is a plain pydantic ``BaseModel``, so a field declared
    without its hand-mapped env read would leave the documented watchdog
    knob (#2763) a silent no-op.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("SENSOR_RUNNER_STALL_AFTER_TICKS", "12")
    get_settings.cache_clear()
    try:
        assert get_settings().sensor_runner_stall_after_ticks == 12
    finally:
        get_settings.cache_clear()


def test_result_handle_max_spill_rows_defaults_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``RESULT_HANDLE_MAX_SPILL_ROWS`` → the 10000 field default."""
    _base_env(monkeypatch)
    monkeypatch.delenv("RESULT_HANDLE_MAX_SPILL_ROWS", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().result_handle_max_spill_rows == 10000
    finally:
        get_settings.cache_clear()


def test_result_handle_max_spill_rows_env_override_takes_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``RESULT_HANDLE_MAX_SPILL_ROWS`` flows through ``get_settings()``.

    Regression guard for the wiring gap where the field was declared on
    :class:`Settings` but never read from the environment, so the
    documented operator override was a silent no-op and the 10000 default
    always won.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("RESULT_HANDLE_MAX_SPILL_ROWS", "250000")
    get_settings.cache_clear()
    try:
        assert get_settings().result_handle_max_spill_rows == 250000
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #3639 — dedicated result-cache store URL, password, and writer gate
# ---------------------------------------------------------------------------


def _clear_result_cache_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "RESULT_CACHE_REDIS_URL",
        "RESULT_CACHE_REDIS_PASSWORD",
        "RESULT_CACHE_WRITER_ENABLED",
        "BROADCAST_REDIS_URL",
        "BROADCAST_REDIS_PASSWORD",
    ):
        monkeypatch.delenv(name, raising=False)


def test_result_cache_falls_back_to_broadcast_store_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``RESULT_CACHE_REDIS_URL`` → broadcast URL and password, writer off."""
    _base_env(monkeypatch)
    _clear_result_cache_env(monkeypatch)
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379/0")
    monkeypatch.setenv("BROADCAST_REDIS_PASSWORD", "bc-pass")
    get_settings.cache_clear()
    try:
        s = get_settings()
        assert s.result_cache_redis_url == s.broadcast_redis_url
        assert s.result_cache_redis_password == "bc-pass"
        assert s.result_cache_writer_enabled is False
    finally:
        get_settings.cache_clear()


def test_result_cache_env_overrides_take_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A set URL uses its own password (not the broadcast one) and the gate parses."""
    _base_env(monkeypatch)
    _clear_result_cache_env(monkeypatch)
    monkeypatch.setenv("BROADCAST_REDIS_PASSWORD", "bc-pass")
    monkeypatch.setenv("RESULT_CACHE_REDIS_URL", "redis://result-cache.test:6379/0")
    monkeypatch.setenv("RESULT_CACHE_WRITER_ENABLED", "true")
    get_settings.cache_clear()
    try:
        s = get_settings()
        assert s.result_cache_redis_url == "redis://result-cache.test:6379/0"
        assert s.result_cache_redis_password is None
        assert s.result_cache_writer_enabled is True
    finally:
        get_settings.cache_clear()
    monkeypatch.setenv("RESULT_CACHE_REDIS_PASSWORD", "rc-pass")
    get_settings.cache_clear()
    try:
        assert get_settings().result_cache_redis_password == "rc-pass"
    finally:
        get_settings.cache_clear()


def test_result_cache_url_rejects_unsupported_scheme() -> None:
    """``valkey://`` (and other non-redis-py schemes) fail at construction."""
    with pytest.raises(ValidationError, match="RESULT_CACHE_REDIS_URL"):
        Settings(
            **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
            result_cache_redis_url="valkey://result-cache.test:6379",
        )


# ---------------------------------------------------------------------------
# #3178 — service-account marker claim / prefix env round-trips
# ---------------------------------------------------------------------------


def test_service_account_marker_defaults_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset markers → Keycloak's ``preferred_username`` / ``service-account-`` defaults."""
    _base_env(monkeypatch)
    monkeypatch.delenv("JWT_SERVICE_ACCOUNT_USERNAME_CLAIM", raising=False)
    monkeypatch.delenv("JWT_SERVICE_ACCOUNT_USERNAME_PREFIX", raising=False)
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.jwt_service_account_username_claim == "preferred_username"
        assert settings.jwt_service_account_username_prefix == "service-account-"
    finally:
        get_settings.cache_clear()


def test_service_account_marker_env_overrides_take_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``JWT_SERVICE_ACCOUNT_USERNAME_CLAIM`` / ``_PREFIX`` flow through ``get_settings()``.

    The same inert-mapping trap the other round-trips pin: ``Settings`` is a
    plain ``BaseModel`` whose ``get_settings()`` hand-maps every env var, so
    a field declared without its mapping would leave the #3178 service-account
    classification knobs a silent no-op.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("JWT_SERVICE_ACCOUNT_USERNAME_CLAIM", "client_id")
    monkeypatch.setenv("JWT_SERVICE_ACCOUNT_USERNAME_PREFIX", "svc:")
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.jwt_service_account_username_claim == "client_id"
        assert settings.jwt_service_account_username_prefix == "svc:"
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# G11.5-T6 #1080 — AGENT_RUNS_DISABLED_TENANTS UUID validation
# ---------------------------------------------------------------------------


# Whitespace tolerated; trailing comma -> empty chunk skipped; doubled
# commas tolerated (the gate parser already skips empties so the
# validator's accept-set matches it exactly).
_UUID_A = "11111111-1111-1111-1111-111111111111"
_UUID_B = "22222222-2222-2222-2222-222222222222"


@pytest.mark.parametrize(
    "raw",
    [
        "",  # default / "no tenants disabled"
        _UUID_A,
        f"{_UUID_A},{_UUID_B}",
        f"  {_UUID_A}  ,  {_UUID_B}  ",
        f"{_UUID_A},",
        f",,{_UUID_A},,",
    ],
)
def test_agent_runs_disabled_tenants_accepts_uuid_csv(raw: str) -> None:
    """Valid CSVs of UUIDs (including the empty default) construct without raising.

    CR iter-3 B1 (G11.5-T6 #1080) — fail-fast at startup when the
    kill-switch list is malformed, but tolerate the empty value (the
    documented default) and benign whitespace / separator artefacts so
    the validator's accept-set is exactly the gate parser's accept-set
    in :func:`~meho_backplane.operations.budget_enforcement.evaluate_pre_run_budget`.
    """
    settings = Settings(
        **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
        agent_runs_disabled_tenants=raw,
    )
    assert settings.agent_runs_disabled_tenants == raw


@pytest.mark.parametrize(
    "raw",
    [
        "not-a-uuid",
        "11111111-1111-1111-1111-111111111111,nope",
        "abc123",
        "11111111-1111-1111-1111-11111111111",  # one digit short
    ],
)
def test_agent_runs_disabled_tenants_rejects_non_uuid(raw: str) -> None:
    """Any non-UUID entry fails :class:`Settings` construction with a clear message.

    CR iter-3 B1 — a malformed UUID in ``AGENT_RUNS_DISABLED_TENANTS``
    would otherwise survive startup and silently match nothing at
    gate-evaluation time, leaving the deploy thinking it's
    kill-switched when it isn't. Eager validation at construction time
    surfaces the typo with the offending entry quoted in the error
    message so the operator can fix the env var from the failure text
    alone.
    """
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
            agent_runs_disabled_tenants=raw,
        )
    assert "AGENT_RUNS_DISABLED_TENANTS" in str(exc_info.value)


# ---------------------------------------------------------------------------
# #3997 — AGENT_MAX_OUTPUT_TOKENS output limit for the agent's model requests
# ---------------------------------------------------------------------------


def test_agent_max_output_tokens_defaults_to_4096_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``AGENT_MAX_OUTPUT_TOKENS`` keeps the old 4096 limit."""
    _base_env(monkeypatch)
    monkeypatch.delenv("AGENT_MAX_OUTPUT_TOKENS", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().agent_max_output_tokens == 4096
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("raw", ["1", "8192", "128000"])
def test_agent_max_output_tokens_env_override_takes_effect(
    monkeypatch: pytest.MonkeyPatch,
    raw: str,
) -> None:
    """A value inside [1, 128000] flows through ``get_settings()``."""
    _base_env(monkeypatch)
    monkeypatch.setenv("AGENT_MAX_OUTPUT_TOKENS", raw)
    get_settings.cache_clear()
    try:
        assert get_settings().agent_max_output_tokens == int(raw)
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("raw", ["0", "-1", "128001"])
def test_agent_max_output_tokens_out_of_bounds_stops_start(
    monkeypatch: pytest.MonkeyPatch,
    raw: str,
) -> None:
    """A value outside [1, 128000] fails with an error that names the setting."""
    _base_env(monkeypatch)
    monkeypatch.setenv("AGENT_MAX_OUTPUT_TOKENS", raw)
    get_settings.cache_clear()
    try:
        with pytest.raises(ValidationError, match="agent_max_output_tokens"):
            get_settings()
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #3852 — VAULT_OIDC_ROLE_BY_TENANT <uuid>=<role> CSV validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "",  # default / "no per-tenant roles"
        f"{_UUID_A}=meho-mcp-sandbox",
        f"{_UUID_A}=meho-mcp-sandbox,{_UUID_B}=meho-mcp-other",
        f"  {_UUID_A} = meho-mcp-sandbox  ",
        f"{_UUID_A}=meho-mcp-sandbox,",
        f",,{_UUID_A}=meho-mcp-sandbox,,",
    ],
)
def test_vault_oidc_role_by_tenant_accepts_uuid_role_csv(raw: str) -> None:
    """Valid ``<uuid>=<role>`` CSVs (including the empty default) construct."""
    settings = Settings(
        **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
        vault_oidc_role_by_tenant=raw,
    )
    assert settings.vault_oidc_role_by_tenant == raw


@pytest.mark.parametrize(
    "raw",
    [
        f"{_UUID_A}",  # missing '=' + role
        f"{_UUID_A}=",  # blank role
        "not-a-uuid=meho-mcp-sandbox",  # bad UUID key
        f"{_UUID_A}=meho-mcp-sandbox,bad=meho-mcp-other",  # one bad key
    ],
)
def test_vault_oidc_role_by_tenant_rejects_malformed(raw: str) -> None:
    """A malformed entry fails construction so a misrouted Vault login cannot
    survive startup silently (the loud gate for the fail-closed setting)."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
            vault_oidc_role_by_tenant=raw,
        )
    assert "VAULT_OIDC_ROLE_BY_TENANT" in str(exc_info.value)


@pytest.mark.parametrize("raw", ["", _UUID_A, f"{_UUID_A},{_UUID_B}", f" {_UUID_A} ,,"])
def test_vault_oidc_role_tenants_accepts_uuid_csv(raw: str) -> None:
    settings = Settings(
        **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
        vault_oidc_role_tenants=raw,
    )
    assert settings.vault_oidc_role_tenants == raw


@pytest.mark.parametrize("raw", ["not-a-uuid", f"{_UUID_A},bad", ",", " , ,"])
def test_vault_oidc_role_tenants_rejects_malformed(raw: str) -> None:
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
            vault_oidc_role_tenants=raw,
        )
    assert "VAULT_OIDC_ROLE_TENANTS" in str(exc_info.value)


# ---------------------------------------------------------------------------
# #1725 M2 — vault_kv_tenant_scope_prefix template validation at construction
# ---------------------------------------------------------------------------


def test_vault_tenant_scope_prefix_default_is_valid() -> None:
    """The shipped default-on prefix constructs without raising.

    The mount-pinned ``secret/tenants/{tenant_id}/`` default carries the
    required ``{tenant_id}`` placeholder and no other, so it passes the
    construction-time template check.
    """
    settings = Settings(**_settings_kwargs("sqlite+aiosqlite:///:memory:"))  # type: ignore[arg-type]
    assert settings.vault_kv_tenant_scope_prefix == "secret/tenants/{tenant_id}/"


@pytest.mark.parametrize(
    "raw",
    [
        "",  # explicit-disable sentinel
        "   ",  # whitespace-only → disabled
        "secret/tenants/{tenant_id}/",  # the default
        "kv-prod/{tenant_id}/",  # custom mount, single placeholder
        "{tenant_id}/",  # path-only single placeholder
    ],
)
def test_vault_tenant_scope_prefix_accepts_valid_templates(raw: str) -> None:
    """The empty sentinel and any clean single-``{tenant_id}`` template construct."""
    settings = Settings(
        **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
        vault_kv_tenant_scope_prefix=raw,
    )
    assert settings.vault_kv_tenant_scope_prefix == raw


@pytest.mark.parametrize(
    "raw",
    [
        "secret/tenants/",  # missing the {tenant_id} placeholder
        "secret/tenants/{tenant_id",  # unbalanced brace
        "secret/tenants/{0}/",  # positional placeholder, not named
        "secret/tenants/{tenant_id}/{region}/",  # extra placeholder
        "secret/{sub}/{tenant_id}/",  # extra named placeholder
    ],
)
def test_vault_tenant_scope_prefix_rejects_malformed_templates(raw: str) -> None:
    """A non-empty prefix that isn't a clean ``{tenant_id}`` template fails construction.

    #1725 M2 — a malformed override would otherwise fail at first
    ``vault.kv.*`` call (and a placeholder-less one silently collapses
    every operator to one shared namespace). Eager validation at
    construction surfaces the misconfig at pod startup with the offending
    value quoted.
    """
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            **_settings_kwargs("sqlite+aiosqlite:///:memory:"),  # type: ignore[arg-type]
            vault_kv_tenant_scope_prefix=raw,
        )
    assert "VAULT_KV_TENANT_SCOPE_PREFIX" in str(exc_info.value)


# ---------------------------------------------------------------------------
# #2229 (Initiative #2227) — CREDENTIAL_BACKEND env knob
# ---------------------------------------------------------------------------


def test_credential_backend_defaults_to_vault_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``CREDENTIAL_BACKEND`` → ``vault`` (zero migration for existing installs)."""
    _base_env(monkeypatch)
    monkeypatch.delenv("CREDENTIAL_BACKEND", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().credential_backend == "vault"
    finally:
        get_settings.cache_clear()


def test_credential_backend_reads_env_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A set ``CREDENTIAL_BACKEND`` names the schemeless default backend."""
    _base_env(monkeypatch)
    monkeypatch.setenv("CREDENTIAL_BACKEND", "gsm")
    get_settings.cache_clear()
    try:
        assert get_settings().credential_backend == "gsm"
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("raw", ["", "   ", "\n"])
def test_credential_backend_blank_env_falls_back_to_vault(
    monkeypatch: pytest.MonkeyPatch,
    raw: str,
) -> None:
    """A blank / whitespace-only value falls back to ``vault``, never an empty kind.

    A blank chart value must not yield an unknown ("") backend kind — the
    ``min_length=1`` field would reject it and every credential read would
    fail. The env loader coerces blank to the ``vault`` default.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("CREDENTIAL_BACKEND", raw)
    get_settings.cache_clear()
    try:
        assert get_settings().credential_backend == "vault"
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #2230 (Initiative #2227) — GSM_IMPERSONATE_SA env knob
# ---------------------------------------------------------------------------


def test_gsm_impersonate_sa_defaults_to_empty_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``GSM_IMPERSONATE_SA`` → empty (direct-ADC read, no impersonation)."""
    _base_env(monkeypatch)
    monkeypatch.delenv("GSM_IMPERSONATE_SA", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().gsm_impersonate_sa == ""
    finally:
        get_settings.cache_clear()


def test_gsm_impersonate_sa_reads_and_strips_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A set ``GSM_IMPERSONATE_SA`` names the SA to impersonate; whitespace is stripped."""
    _base_env(monkeypatch)
    monkeypatch.setenv("GSM_IMPERSONATE_SA", "  reader@proj.iam.gserviceaccount.com \n")
    get_settings.cache_clear()
    try:
        assert get_settings().gsm_impersonate_sa == "reader@proj.iam.gserviceaccount.com"
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #2231 (Initiative #2227) — GSM_PROJECT env knob
# ---------------------------------------------------------------------------


def test_gsm_project_defaults_to_empty_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``GSM_PROJECT`` → empty (correct for every Vault install)."""
    _base_env(monkeypatch)
    monkeypatch.delenv("GSM_PROJECT", raising=False)
    get_settings.cache_clear()
    try:
        assert get_settings().gsm_project == ""
    finally:
        get_settings.cache_clear()


# #2232 (Initiative #2227) — GSM_WIF_* Workload Identity Federation knobs
# ---------------------------------------------------------------------------


def test_gsm_wif_defaults_are_empty_or_oidc_jwt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset GSM_WIF_* ⇒ empty audience/pool/provider/SA (SA-direct path) and
    the OIDC-JWT subject-token type default."""
    _base_env(monkeypatch)
    for key in (
        "GSM_WIF_AUDIENCE",
        "GSM_WIF_POOL_ID",
        "GSM_WIF_PROVIDER_ID",
        "GSM_WIF_SERVICE_ACCOUNT",
        "GSM_WIF_SUBJECT_TOKEN_TYPE",
    ):
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.gsm_wif_audience == ""
        assert settings.gsm_wif_pool_id == ""
        assert settings.gsm_wif_provider_id == ""
        assert settings.gsm_wif_service_account == ""
        assert settings.gsm_wif_subject_token_type == "urn:ietf:params:oauth:token-type:jwt"
    finally:
        get_settings.cache_clear()


def test_gsm_project_reads_and_strips_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A set ``GSM_PROJECT`` names the GCP project the GSM backend reads under; stripped."""
    _base_env(monkeypatch)
    monkeypatch.setenv("GSM_PROJECT", "  my-gcp-project \n")
    get_settings.cache_clear()
    try:
        assert get_settings().gsm_project == "my-gcp-project"
    finally:
        get_settings.cache_clear()


def test_gsm_wif_reads_and_strips_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Set GSM_WIF_* values are read and surrounding whitespace stripped."""
    _base_env(monkeypatch)
    monkeypatch.setenv(
        "GSM_WIF_AUDIENCE",
        "  //iam.googleapis.com/projects/123/locations/global/"
        "workloadIdentityPools/meho-pool/providers/keycloak \n",
    )
    monkeypatch.setenv("GSM_WIF_POOL_ID", " meho-pool ")
    monkeypatch.setenv("GSM_WIF_PROVIDER_ID", " keycloak ")
    monkeypatch.setenv("GSM_WIF_SERVICE_ACCOUNT", " reader@proj.iam.gserviceaccount.com ")
    monkeypatch.setenv("GSM_WIF_SUBJECT_TOKEN_TYPE", " urn:ietf:params:oauth:token-type:id_token ")
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.gsm_wif_audience == (
            "//iam.googleapis.com/projects/123/locations/global/"
            "workloadIdentityPools/meho-pool/providers/keycloak"
        )
        assert settings.gsm_wif_pool_id == "meho-pool"
        assert settings.gsm_wif_provider_id == "keycloak"
        assert settings.gsm_wif_service_account == "reader@proj.iam.gserviceaccount.com"
        assert settings.gsm_wif_subject_token_type == "urn:ietf:params:oauth:token-type:id_token"
    finally:
        get_settings.cache_clear()


def test_gsm_wif_subject_token_type_blank_falls_back_to_jwt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A blank GSM_WIF_SUBJECT_TOKEN_TYPE falls back to the OIDC-JWT type
    rather than an empty (min_length=1 rejected) value."""
    _base_env(monkeypatch)
    monkeypatch.setenv("GSM_WIF_SUBJECT_TOKEN_TYPE", "   ")
    get_settings.cache_clear()
    try:
        assert get_settings().gsm_wif_subject_token_type == "urn:ietf:params:oauth:token-type:jwt"
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #2757 — VAULT_CHECK_RUNNER_ROLE optional per-principal role for the
# check-runner's background dispatch
# ---------------------------------------------------------------------------


def test_vault_check_runner_role_defaults_to_none_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``VAULT_CHECK_RUNNER_ROLE`` → ``None`` (AC1).

    The whole point of the setting is that an install that never sets it is
    byte-for-byte unchanged: the role selection in
    ``vault_client_for_operator`` falls back to ``vault_oidc_role`` for every
    login, exactly as before this setting existed. Assert the wide role still
    resolves to its documented default alongside the ``None`` marker.
    """
    _base_env(monkeypatch)
    monkeypatch.delenv("VAULT_CHECK_RUNNER_ROLE", raising=False)
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.vault_check_runner_role is None
        assert settings.vault_oidc_role == "meho-mcp"
    finally:
        get_settings.cache_clear()


def test_vault_check_runner_role_reads_from_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A set ``VAULT_CHECK_RUNNER_ROLE`` populates the dedicated-role setting (AC1)."""
    _base_env(monkeypatch)
    monkeypatch.setenv("VAULT_CHECK_RUNNER_ROLE", "meho-check-runner")
    get_settings.cache_clear()
    try:
        assert get_settings().vault_check_runner_role == "meho-check-runner"
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("raw", ["", "   "])
def test_vault_check_runner_role_blank_normalises_to_none(
    monkeypatch: pytest.MonkeyPatch,
    raw: str,
) -> None:
    """A blank/whitespace-only value normalises to ``None`` (AC1).

    ``None`` and empty are deliberately the same "unset" state: the role
    selection uses ``vault_check_runner_role or vault_oidc_role``, so a blank
    value must not become a truthy role name that would send every background
    login to an empty role. Normalising at ingest keeps the unset-preserves-
    behaviour contract from depending on the ``or`` alone.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("VAULT_CHECK_RUNNER_ROLE", raw)
    get_settings.cache_clear()
    try:
        assert get_settings().vault_check_runner_role is None
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #3366 — result_query bounded query-surface knobs
# ---------------------------------------------------------------------------


def test_result_query_bounds_default_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset → the documented defaults (500 rows / 256 KB / 10 s / 4 / 4 / 0).

    ``Settings`` is a plain ``BaseModel``, so a field only reads its env var
    if ``get_settings`` hand-maps it. This pins that each knob's default flows
    through the constructor when the env var is absent.
    """
    _base_env(monkeypatch)
    for var in (
        "RESULT_QUERY_MAX_OUTPUT_ROWS",
        "RESULT_QUERY_MAX_OUTPUT_BYTES",
        "RESULT_QUERY_TIMEOUT_SECONDS",
        "RESULT_QUERY_EXECUTOR_WORKERS",
        "RESULT_QUERY_TENANT_CONCURRENCY",
        "RESULT_QUERY_RATE_PER_MINUTE",
        "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES",
        "RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES",
    ):
        monkeypatch.delenv(var, raising=False)
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.result_query_max_output_rows == 500
        assert settings.result_query_max_output_bytes == 262144
        assert settings.result_query_timeout_seconds == 10
        assert settings.result_query_executor_workers == 4
        assert settings.result_query_tenant_concurrency == 4
        assert settings.result_query_rate_per_minute == 0
        assert settings.result_complete_response_wire_max_bytes == 262144
        assert settings.result_query_response_wire_max_bytes == 2097152
    finally:
        get_settings.cache_clear()


def test_result_query_bounds_read_from_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each knob's env var is hand-mapped in ``get_settings`` (not inert).

    A field without a constructor mapping stays at its default forever — the
    silent-inert trap #3366 called out. This proves every env var reaches
    the constructed ``Settings``.
    """
    _base_env(monkeypatch)
    monkeypatch.setenv("RESULT_QUERY_MAX_OUTPUT_ROWS", "250")
    monkeypatch.setenv("RESULT_QUERY_MAX_OUTPUT_BYTES", "131072")
    monkeypatch.setenv("RESULT_QUERY_TIMEOUT_SECONDS", "9")
    monkeypatch.setenv("RESULT_QUERY_EXECUTOR_WORKERS", "8")
    monkeypatch.setenv("RESULT_QUERY_TENANT_CONCURRENCY", "2")
    monkeypatch.setenv("RESULT_QUERY_RATE_PER_MINUTE", "120")
    monkeypatch.setenv("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", "65536")
    monkeypatch.setenv("RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES", "524288")
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.result_query_max_output_rows == 250
        assert settings.result_query_max_output_bytes == 131072
        assert settings.result_query_timeout_seconds == 9
        assert settings.result_query_executor_workers == 8
        assert settings.result_query_tenant_concurrency == 2
        assert settings.result_query_rate_per_minute == 120
        assert settings.result_complete_response_wire_max_bytes == 65536
        assert settings.result_query_response_wire_max_bytes == 524288
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize(
    "field",
    [
        "result_query_max_output_rows",
        "result_query_max_output_bytes",
        "result_query_timeout_seconds",
        "result_query_executor_workers",
        "result_query_tenant_concurrency",
        "result_complete_response_wire_max_bytes",
        "result_query_response_wire_max_bytes",
    ],
)
def test_result_query_bounds_reject_non_positive(field: str) -> None:
    """Each knob is ``gt=0`` — a zero/negative value fails construction."""
    with pytest.raises(ValidationError):
        Settings(
            keycloak_issuer_url="https://keycloak.test/realms/meho",
            keycloak_audience="meho-backplane",
            vault_addr="https://vault.test",
            database_url="sqlite+aiosqlite:///:memory:",
            **{field: 0},
        )


@pytest.mark.parametrize("value", [1, 64, RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES - 1])
def test_complete_response_ceiling_below_floor_is_rejected(value: int) -> None:
    """A ceiling the completed-operation receipt cannot fit fails at startup (#3641)."""
    with pytest.raises(ValidationError, match="receipt of a completed operation"):
        Settings(
            keycloak_issuer_url="https://keycloak.test/realms/meho",
            keycloak_audience="meho-backplane",
            vault_addr="https://vault.test",
            database_url="sqlite+aiosqlite:///:memory:",
            result_complete_response_wire_max_bytes=value,
        )


def test_complete_response_ceiling_at_floor_is_accepted() -> None:
    settings = Settings(
        keycloak_issuer_url="https://keycloak.test/realms/meho",
        keycloak_audience="meho-backplane",
        vault_addr="https://vault.test",
        database_url="sqlite+aiosqlite:///:memory:",
        result_complete_response_wire_max_bytes=RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES,
    )
    assert settings.result_complete_response_wire_max_bytes == 2048


@pytest.mark.parametrize(("value", "expected"), [(None, 16777216), ("4096", 4096)])
def test_result_handle_max_record_bytes_default_and_override(
    monkeypatch: pytest.MonkeyPatch, value: str | None, expected: int
) -> None:
    _base_env(monkeypatch)
    if value is None:
        monkeypatch.delenv("RESULT_HANDLE_MAX_RECORD_BYTES", raising=False)
    else:
        monkeypatch.setenv("RESULT_HANDLE_MAX_RECORD_BYTES", value)
    get_settings.cache_clear()
    try:
        assert get_settings().result_handle_max_record_bytes == expected
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("value", [0, -1])
def test_result_handle_max_record_bytes_rejects_nonpositive_values(value: int) -> None:
    """The per-record bound is always positive in validated settings."""
    with pytest.raises(ValidationError):
        Settings(
            **_settings_kwargs("sqlite+aiosqlite:///:memory:"),
            result_handle_max_record_bytes=value,
        )


def test_ui_session_lifetimes_default_to_the_login_server_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset → 1 hour without use, 10 hours at most (#5518).

    The same values as the shipped realm's ``ssoSessionIdleTimeout`` and
    ``ssoSessionMaxLifespan``, so the console session does not outlive
    the login server's session. Both the pydantic default and the
    ``get_settings()`` env default are checked.
    """
    _base_env(monkeypatch)
    monkeypatch.delenv("UI_SESSION_SLIDING_EXTENSION_SECONDS", raising=False)
    monkeypatch.delenv("UI_SESSION_ABSOLUTE_LIFETIME_SECONDS", raising=False)
    assert Settings.model_fields["ui_session_absolute_lifetime_seconds"].default == 36000
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.ui_session_sliding_extension_seconds == 3600
        assert settings.ui_session_absolute_lifetime_seconds == 36000
    finally:
        get_settings.cache_clear()


def test_agent_reads_custom_description_is_off_unless_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ``AGENT_READS_CUSTOM_DESCRIPTION`` switch is off by default (#4753)."""
    _base_env(monkeypatch)
    monkeypatch.delenv("AGENT_READS_CUSTOM_DESCRIPTION", raising=False)
    assert Settings.model_fields["agent_reads_custom_description"].default is False
    get_settings.cache_clear()
    try:
        assert get_settings().agent_reads_custom_description is False
        monkeypatch.setenv("AGENT_READS_CUSTOM_DESCRIPTION", "true")
        get_settings.cache_clear()
        assert get_settings().agent_reads_custom_description is True
    finally:
        get_settings.cache_clear()
