# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""End-to-end tests for the federation-proof authenticated health route.

Covers Task #24's acceptance criteria:

* Happy path: a valid JWT plus a reachable Vault returns 200 with the
  full federation-chain response shape (operator identity, vault
  status, db status). The Vault test secret read succeeds and its
  KV v2 metadata version surfaces in ``vault.detail``.
* 401 on missing ``Authorization`` header (delegated to ``verify_jwt``;
  asserted here as a contract guard so future refactors of the wrapper
  cannot regress the auth gate).
* Vault unreachable: returns **200** with ``vault.reachable=false`` and
  a structured ``detail`` — never a 5xx. The smoke test reads this
  flag, so the no-5xx contract is load-bearing.
* Vault read failure (login succeeds but secret read raises): returns
  200 with ``vault.reachable=true`` and ``vault.read_ok=false``.
* Operator-identity propagation: every log line emitted under the
  authenticated request carries ``operator_sub`` matching the JWT's
  ``sub`` claim, including the middleware's ``request_completed`` line.

Comprehensive failure-mode coverage (expired / wrong-aud / wrong-iss /
tampered JWT, every Vault error subclass, etc.) belongs to Task #25;
this file ships a happy-path-plus-sanity-check suite so #24 can land in
isolation.

Test strategy:

* Mock Keycloak via the same ``respx`` pattern Task #22 uses — RSA
  fixture key, JWKS document, JWT signed locally.
* Mock Vault via the same ``_install_fake_client`` pattern Task #23
  uses — patch ``meho_backplane.auth.vault._build_client`` to return
  a controllable fake; configure the fake's ``read_secret_version``
  return value or raise behaviour per scenario.
* Capture logs via the same in-memory ``StringIO`` buffer pattern
  ``test_observability`` uses — rebind ``structlog``'s factory so we
  can parse each emitted JSON line.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
import structlog
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from structlog.tracebacks import ExceptionDictTransformer

from meho_backplane.auth import vault as vault_module
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.vault import VaultConnector, register_vault_typed_operations
from meho_backplane.db.migrations import alembic_config
from meho_backplane.main import app
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID as _DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from ._oidc_jwt_helpers import mint_token as _mint_token
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from ._oidc_jwt_helpers import public_jwks as _public_jwks

# ---------------------------------------------------------------------------
# Settings + JWKS-cache fixtures (mirror Task #22 / #23 patterns)
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` reads, around every test."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.delenv("AGENT_DEFAULT_MODEL", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _isolated_jwks_cache() -> Iterator[None]:
    """Empty the module-level JWKS cache around every test."""
    clear_jwks_cache()
    yield
    clear_jwks_cache()


@pytest.fixture(autouse=True)
def _registered_vault_substrate(_settings_env: None) -> Iterator[None]:
    """Re-establish the v2 connector entry + the Vault descriptor rows (the proof read too).

    The TestClient fixture intentionally does **not** use the
    ``with TestClient(app) as client`` form (entering it would re-run
    ``configure_logging`` via the lifespan and clobber the log
    capture), so the lifespan's ``run_typed_op_registrars`` step
    never runs in this test file. We replicate the two things the
    lifespan would have done — v2 registry entry + typed-op
    descriptor upsert — directly in this autouse fixture so the
    dispatcher's natural-key lookup finds the row at request time.

    A stub embedding service avoids the ONNX model load that the
    autouse default ``register_typed_operation`` would otherwise
    pull from disk on every test.
    """
    clear_registry()
    register_connector_v2(
        product="vault",
        version="1.x",
        impl_id="vault",
        cls=VaultConnector,
    )
    reset_dispatcher_caches()
    stub_embedding_service = AsyncMock()
    stub_embedding_service.encode_one.return_value = [0.1] * 384
    stub_embedding_service.encode.return_value = [[0.1] * 384]
    stub_embedding_service.dimension = 384
    # ``register_vault_typed_operations`` is async; we run it on a
    # dedicated loop here so the sync TestClient driving the request
    # afterwards isn't sharing an event loop with the registration
    # commit. ``asyncio.run`` spins up + tears down the loop cleanly
    # without leaking it into the request-time event loop pytest-asyncio
    # creates per test.
    asyncio.run(register_vault_typed_operations(embedding_service=stub_embedding_service))
    yield
    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# Vault fake (lifted shape from tests/test_auth_vault.py)
# ---------------------------------------------------------------------------


@dataclass
class _FakeJWTAuth:
    login_calls: list[dict[str, Any]] = field(default_factory=list)
    raise_on_login: Exception | None = None
    issued_token: str = "fake-vault-token"
    parent: _FakeClient | None = None

    def jwt_login(self, role: str, jwt: str, path: str | None = None) -> dict[str, Any]:
        self.login_calls.append({"role": role, "jwt": jwt, "path": path})
        if self.raise_on_login is not None:
            raise self.raise_on_login
        if self.parent is not None:
            self.parent.token = self.issued_token
        return {"auth": {"client_token": self.issued_token}}


@dataclass
class _FakeTokenAuth:
    revoke_calls: int = 0

    def revoke_self(self, mount_point: str = "token") -> None:
        self.revoke_calls += 1


@dataclass
class _FakeAuth:
    jwt: _FakeJWTAuth
    token: _FakeTokenAuth


@dataclass
class _FakeKVv2:
    """Stand-in for ``client.secrets.kv.v2``.

    Returns the canonical hvac KV v2 read shape:
    ``{"data": {"data": <secret>, "metadata": {"version": int, ...}}}``.
    Tests pin ``read_exc`` to raise from the read, leaving login intact.
    """

    secret: dict[str, Any] = field(default_factory=lambda: {"username": "demo"})
    version: int = 7
    read_calls: list[dict[str, Any]] = field(default_factory=list)
    read_exc: Exception | None = None

    def read_secret_version(
        self, path: str, mount_point: str = "secret", **_kwargs: Any
    ) -> dict[str, Any]:
        self.read_calls.append({"path": path, "mount_point": mount_point})
        if self.read_exc is not None:
            raise self.read_exc
        return {
            "data": {
                "data": self.secret,
                # The metadata of a real KV v2 read: the proof read checks each part.
                "metadata": {
                    "version": self.version,
                    "created_time": "2026-01-01T00:00:00.000000Z",
                    "deletion_time": "",
                    "destroyed": False,
                },
            }
        }


@dataclass
class _FakeKV:
    v2: _FakeKVv2


@dataclass
class _FakeSecrets:
    kv: _FakeKV


@dataclass
class _FakeSysBackend:
    payload: Any = None

    def read_health_status(self, *, method: str = "HEAD", **_kwargs: Any) -> Any:
        return self.payload


@dataclass
class _FakeClient:
    url: str
    timeout: float
    namespace: str | None
    token: str | None
    auth: _FakeAuth
    sys: _FakeSysBackend
    secrets: _FakeSecrets


def _install_fake_vault(
    monkeypatch: pytest.MonkeyPatch,
    *,
    login_exc: Exception | None = None,
    read_exc: Exception | None = None,
    secret: dict[str, Any] | None = None,
    version: int = 7,
) -> _FakeClient:
    jwt_auth = _FakeJWTAuth(raise_on_login=login_exc)
    token_auth = _FakeTokenAuth()
    kv_v2 = _FakeKVv2(
        secret=secret or {"username": "demo"},
        version=version,
        read_exc=read_exc,
    )
    fake = _FakeClient(
        url="https://vault.test",
        timeout=5.0,
        namespace=None,
        token=None,
        auth=_FakeAuth(jwt=jwt_auth, token=token_auth),
        sys=_FakeSysBackend(),
        secrets=_FakeSecrets(kv=_FakeKV(v2=kv_v2)),
    )
    jwt_auth.parent = fake

    def _fake_build_client(_settings: Any, *, token: str | None = None) -> _FakeClient:
        fake.token = token
        return fake

    monkeypatch.setattr(vault_module, "_build_client", _fake_build_client)
    return fake


# ---------------------------------------------------------------------------
# Log capture (mirrors tests/test_observability.py)
# ---------------------------------------------------------------------------


def _configure_capture(buf: io.StringIO) -> None:
    structlog.reset_defaults()
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            # Same as production: no frame locals in the log line.
            structlog.processors.ExceptionRenderer(ExceptionDictTransformer(show_locals=False)),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        logger_factory=structlog.PrintLoggerFactory(file=buf),
        cache_logger_on_first_use=False,
    )


@pytest.fixture
def log_buffer() -> Iterator[io.StringIO]:
    buf = io.StringIO()
    _configure_capture(buf)
    yield buf
    structlog.reset_defaults()


@pytest.fixture
def client(log_buffer: io.StringIO) -> Iterator[TestClient]:
    """``TestClient`` driving the production ``app`` with logs captured.

    The ``log_buffer`` fixture must come first so structlog's factory
    is rebound before any handler logs through it. The ``with`` form
    is *not* used: entering it would re-run ``configure_logging`` via
    the lifespan and clobber the capture (same trick as
    ``test_observability``).
    """
    yield TestClient(app)


def _read_log_lines(buf: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Header-shape failures
# ---------------------------------------------------------------------------


def test_missing_authorization_returns_401(client: TestClient) -> None:
    """Without a Bearer token the wrapper inherits ``verify_jwt``'s 401."""
    response = client.get("/api/v1/health")
    assert response.status_code == 401
    assert response.json() == {"detail": "missing_token"}


# ---------------------------------------------------------------------------
# Happy path — full chain green
# ---------------------------------------------------------------------------


def test_happy_path_returns_full_federation_response(
    client: TestClient,
    log_buffer: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid JWT + reachable Vault + secret read OK → 200 with full shape."""
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(key, sub="op-100", name="Alice", email="alice@example.com")
    fake = _install_fake_vault(monkeypatch, version=11)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    # ``db.migrated`` now reflects the DB-migration-state probe verdict.
    # Post-T28, the autouse default DATABASE_URL has the audit-log
    # migration applied at fixture setup, so the probe reports healthy
    # and ``migrated`` is True. ``mcp_session_id_capture`` reports the
    # G8.2 audit-replay capture mode (G0.14-T6 #1147); default mode is
    # ``"when_negotiated"`` because ``MCP_REQUIRE_SESSION_ID`` is unset
    # in this test fixture's env (#2700 — capture is negotiated, not
    # guaranteed). ``mcp_protocol_version`` reports the server's
    # build-time pinned MCP revision (G0.14-T13 #1202).
    from meho_backplane.mcp.schemas import PROTOCOL_VERSION

    # #3666: the surface summary depends on which MCP tools the process has
    # registered, which this test does not control. Pin its shape here; the
    # content is pinned by tests/test_mcp_tool_meho_status.py.
    summary = body.pop("surface_summary")
    assert set(summary) == {
        "expected_working_tools",
        "listed_working_tools",
        "missing_working_tools",
        "operator_surface_listed",
    }
    # No ``scope`` claim on the token → not elevated.
    assert summary["operator_surface_listed"] is False

    # #4830: the six gated features ride along with their setting names.
    # Their configured state depends on the env, so pin names + shape here.
    features = body.pop("features")
    assert [entry["name"] for entry in features] == [
        "agent_runtime",
        "ui_surface",
        "audit_replay",
        "approval_queue",
        "approval_custody",
        "vault_tenant_scope",
        "mcp",
    ]
    assert all({"name", "configured", "missing_env"} == set(entry) for entry in features)
    # #4830: the approval key comes from the test env (conftest), so pin the
    # state words, not one value. The default postures are env-independent.
    approvals = body.pop("approvals")
    assert approvals["custody"] in {"configured", "missing"}
    assert "effective_posture" not in approvals
    assert approvals["delegated_decision_posture"] == "production_own_hand_only"

    # #5019: the release that wrote the operation rows. This TestClient
    # never ran the lifespan, so no start has written them yet.
    from meho_backplane.version import build_git_sha

    catalog = body.pop("operation_catalog")
    assert catalog == {
        "state": "not_recorded",
        "this_release": build_git_sha(),
        "written_by_release": None,
        "written_at": None,
    }

    # #5771: the default agent model has a price, so its spend is counted.
    agent_model_spend = body.pop("agent_model_spend")
    assert agent_model_spend == {
        "model": "anthropic:claude-sonnet-5-5",
        "spend_counted": True,
    }

    # #5504: the server's time now, in UTC, to the second. Its value moves,
    # so pin the format here; tests/test_health_server_time.py pins the rest.
    server_time = body.pop("server_time")
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", server_time)

    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    assert body == {
        # #2746: OperatorIdentity now carries tenant_id + tenant_role, so the
        # federation health response echoes the caller's tenant identity too.
        "operator": {
            "sub": "op-100",
            "name": "Alice",
            "email": "alice@example.com",
            "tenant_id": _DEFAULT_TENANT_ID,
            "tenant_role": "operator",
            "tenants": [],
        },
        "vault": {"reachable": True, "read_ok": True, "detail": "version=11", "checked": True},
        # #4830: the probe's revisions ride along so an upgrade can be
        # confirmed from ``meho status``.
        "db": {"migrated": True, "revision": head, "head": head, "detail": f"revision={head}"},
        "mcp_session_id_capture": "when_negotiated",
        "mcp_protocol_version": PROTOCOL_VERSION,
        "yolo_mode": "off",
        # #5036: the plain image carries no connector packages.
        "connector_packages": [],
        # #2763: the runner is enabled by default but this TestClient never
        # runs the lifespan, so no tick has stamped and no baseline is set —
        # the facet reads unknown-not-stalled (the enabled-but-not-started
        # shape; the conftest autouse reset guarantees a clean slate).
        "sensor_runner": {
            "seconds_since_last_tick": None,
            "seconds_since_last_claim": None,
            "stalled": False,
            "stall_threshold_seconds": 60.0,
        },
        # #3025: the add-on pairing facet — empty on an unpaired backplane.
        "pairings": [],
        # #3666: the token carries no ``scope`` claim, so no scopes are granted.
        "granted_scopes": [],
        # #4830: this TestClient never ran the lifespan, so no readiness
        # probe is registered and the snapshot fails closed with no checks.
        "readiness": {"ready": False, "checks": []},
    }

    # Vault was hit with the configured role / mount and the operator's
    # *raw* JWT — bit-for-bit forwarding is what makes the Vault audit
    # row carry the operator's identity.
    assert fake.auth.jwt.login_calls == [
        {"role": "meho-mcp", "jwt": token, "path": "jwt"},
    ]
    # The federation-proof path is hardcoded for v0.1; the health
    # probe does not pass a mount, so the KV-v2 default ("secret")
    # applies.
    assert fake.secrets.kv.v2.read_calls == [
        {"path": "meho/test/federation", "mount_point": "secret"},
    ]
    # Per-request login → revoke pair.
    assert fake.auth.token.revoke_calls == 1


# ---------------------------------------------------------------------------
# Operator-identity propagation
# ---------------------------------------------------------------------------


def test_operator_sub_propagates_into_structlog_contextvars(
    client: TestClient,
    log_buffer: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every log line under an authenticated request carries ``operator_sub``.

    The acceptance criterion that earned this Task its name. Specifically:

    * The handler-emitted ``federation_health_ok`` log line carries
      the JWT's ``sub`` claim.
    * The middleware's own ``request_completed`` line carries the same
      value — proving the binding is live for the entire request scope,
      not just inside the handler.
    """
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(key, sub="op-traceable")
    _install_fake_vault(monkeypatch)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200

    lines = _read_log_lines(log_buffer)

    handler_lines = [line for line in lines if line.get("event") == "federation_health_ok"]
    assert handler_lines, "expected a federation_health_ok log line"
    assert handler_lines[-1].get("operator_sub") == "op-traceable"

    completed_lines = [line for line in lines if line.get("event") == "request_completed"]
    assert completed_lines, "expected a request_completed log line from the middleware"
    # The binding lives in the same contextvar scope the middleware's
    # final log uses, so request_completed inherits operator_sub too.
    assert completed_lines[-1].get("operator_sub") == "op-traceable"


def test_operator_sub_does_not_leak_to_unauthenticated_requests(
    client: TestClient,
    log_buffer: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The middleware's ``clear_contextvars`` zeroes ``operator_sub`` per request.

    Drives an authenticated request first (binding ``operator_sub``),
    then an unauthenticated request to ``/`` on the same TestClient
    (which reuses the same asyncio task). The second request's logs
    must not carry ``operator_sub``.
    """
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(key, sub="op-first")
    _install_fake_vault(monkeypatch)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        first = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    second = client.get("/")  # unauthenticated route on the same client

    assert first.status_code == 200
    assert second.status_code == 200

    lines = _read_log_lines(log_buffer)

    # Match the request_completed line for the second request by path.
    second_completed = [
        line
        for line in lines
        if line.get("event") == "request_completed" and line.get("path") == "/"
    ]
    assert second_completed, "expected a request_completed log line for the second request"
    # No ``operator_sub`` key — the middleware cleared contextvars at
    # request entry, and the unauthenticated route never re-bound it.
    assert "operator_sub" not in second_completed[-1]


# ---------------------------------------------------------------------------
# Vault failure modes — never 5xx, always structured response
# ---------------------------------------------------------------------------


def test_vault_unreachable_returns_200_with_structured_detail(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault TCP failure surfaces as ``vault.reachable=false`` — not a 5xx.

    The smoke test reads the structured ``detail`` to render an
    operator-actionable message; an unhandled 5xx would break the
    dogfood loop's Definition-of-Done bullet 2.
    """
    import requests.exceptions

    key = _make_rsa_keypair("kid-A")
    token = _mint_token(key, sub="op-200")
    _install_fake_vault(
        monkeypatch,
        login_exc=requests.exceptions.ConnectionError("no route to host"),
    )

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["operator"]["sub"] == "op-200"
    assert body["vault"]["reachable"] is False
    assert body["vault"]["read_ok"] is False
    assert body["vault"]["detail"] == "login_failed: VaultUnreachableError"
    # ``db.migrated`` now reflects the T27 probe verdict; post-T28
    # the autouse default has the migration applied, so the probe is
    # healthy and ``migrated`` is True.
    assert body["db"]["migrated"] is True


def test_vault_role_denied_returns_200_with_role_denied_detail(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault 403 surfaces as ``login_failed: VaultRoleDeniedError``."""
    import hvac.exceptions

    key = _make_rsa_keypair("kid-A")
    token = _mint_token(key)
    _install_fake_vault(
        monkeypatch,
        login_exc=hvac.exceptions.Forbidden("role denied"),
    )

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["vault"]["reachable"] is False
    assert body["vault"]["detail"] == "login_failed: VaultRoleDeniedError"


def test_vault_secret_read_failure_returns_200_with_read_failed_detail(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Login succeeds but the secret read raises → ``read_ok=false``.

    The KV mount is missing, the path is missing, or hvac's response
    shape changed. The route surfaces ``read_ok=false`` with a
    structured ``detail`` carrying only the exception class name —
    operator-controllable URL substrings never make it into the body.
    """
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(key)
    _install_fake_vault(
        monkeypatch,
        read_exc=RuntimeError("secret missing"),
    )

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["vault"]["reachable"] is True
    assert body["vault"]["read_ok"] is False
    assert body["vault"]["detail"] == "read_failed: RuntimeError"


def test_vault_malformed_payload_returns_200_with_read_failed_detail(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A malformed hvac payload (missing version key) is a 200, not a 500.

    Regression for the bug where ``_extract_version`` raised ``KeyError``
    on payloads like ``{"data": {}}`` and the exception escaped the route
    as an HTTP 500 — violating AC #3 (the endpoint must never 5xx; a
    Vault read failure is always a 200 with ``vault.read_ok=false``).
    """
    key = _make_rsa_keypair("kid-A")
    token = _mint_token(key)
    fake = _install_fake_vault(monkeypatch)
    # Override the fake's read to return a structurally-broken payload —
    # ``data`` exists but ``metadata`` (and ``version``) do not. The
    # proof read refuses this shape and names the part, never a value.
    monkeypatch.setattr(
        fake.secrets.kv.v2,
        "read_secret_version",
        lambda path, **_kwargs: {"data": {}},
    )

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["vault"]["reachable"] is True
    assert body["vault"]["read_ok"] is False
    assert body["vault"]["detail"] == "read_failed: VaultKvAnswerShapeError"


# ---------------------------------------------------------------------------
# G0.14-T6 (#1147) — mcp_session_id_capture field
# ---------------------------------------------------------------------------


def test_mcp_session_id_capture_default_when_negotiated(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default deploy → ``mcp_session_id_capture == "when_negotiated"`` (#2700).

    Unset ``MCP_REQUIRE_SESSION_ID`` → the field reports
    ``"when_negotiated"``, **not** ``"always"``: a ``Mcp-Session-Id``
    header is captured only when the client negotiated a session via the
    handshake, while a header-less call is accepted and its row's
    ``agent_session_id`` lands as NULL (invisible to session-lineage
    replay). #2700 reported the old ``"always"`` label as a false
    guarantee; the honest label is asserted here.
    """
    monkeypatch.delenv("MCP_REQUIRE_SESSION_ID", raising=False)
    get_settings.cache_clear()

    key = _make_rsa_keypair("kid-capture-negotiated")
    token = _mint_token(key, sub="op-capture-negotiated")
    _install_fake_vault(monkeypatch, version=1)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    capture = response.json()["mcp_session_id_capture"]
    assert capture == "when_negotiated"
    assert capture != "always"


def test_mcp_session_id_capture_enforced_when_env_set(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``MCP_REQUIRE_SESSION_ID=true`` → ``"enforced"``.

    Capture still works the same way (any present header is bound);
    the field flips to ``"enforced"`` to signal that a missing header
    is additionally a JSON-RPC ``-32600`` reject at the transport
    boundary, which compliance deploys mandate.
    """
    monkeypatch.setenv("MCP_REQUIRE_SESSION_ID", "true")
    get_settings.cache_clear()

    key = _make_rsa_keypair("kid-capture-enforced")
    token = _mint_token(key, sub="op-capture-enforced")
    _install_fake_vault(monkeypatch, version=1)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    assert response.json()["mcp_session_id_capture"] == "enforced"


# ---------------------------------------------------------------------------
# G0.14-T13 (#1202) — mcp_protocol_version field
# ---------------------------------------------------------------------------


def test_mcp_protocol_version_reports_server_pinned_revision(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``GET /api/v1/health`` surfaces the server-pinned MCP protocol version.

    Acceptance criterion (G0.14-T13 #1202): the health endpoint includes
    ``mcp_protocol_version`` carrying the build-time constant
    :data:`~meho_backplane.mcp.schemas.PROTOCOL_VERSION` so operators can
    discover the negotiation outcome from a single authenticated GET,
    without having to read CHANGELOGs or open an MCP handshake.

    The field is sourced from the constant, not from a settings field —
    no env-var monkeypatch is needed to exercise it. The test pins the
    expected value to the same constant the production handler reads so
    a future revision bump propagates without surface-test churn.
    """
    from meho_backplane.mcp.schemas import PROTOCOL_VERSION

    key = _make_rsa_keypair("kid-protocol-version")
    token = _mint_token(key, sub="op-protocol-version")
    _install_fake_vault(monkeypatch, version=1)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    assert response.json()["mcp_protocol_version"] == PROTOCOL_VERSION


# ---------------------------------------------------------------------------
# #2763 — sensor_runner liveness facet
# ---------------------------------------------------------------------------


def test_sensor_runner_facet_healthy_when_stamp_is_fresh(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A recently completed tick reads as healthy on ``GET /api/v1/health``.

    Acceptance criterion (#2763): the health response carries the
    checks-runner liveness facet so an external prober can watch the
    evaluation loop. The tick stamp is injected directly onto the
    watchdog module (the stamp-writing path is covered by
    ``tests/test_checks_watchdog.py``; this test owns the route surface).
    """
    from datetime import UTC, datetime, timedelta

    import meho_backplane.checks.watchdog as watchdog

    monkeypatch.setattr(
        watchdog,
        "_LAST_TICK_COMPLETED_AT",
        datetime.now(UTC) - timedelta(seconds=1),
    )
    key = _make_rsa_keypair("kid-runner-healthy")
    token = _mint_token(key, sub="op-runner-healthy")
    _install_fake_vault(monkeypatch, version=1)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    facet = response.json()["sensor_runner"]
    assert facet["stalled"] is False
    assert facet["stall_threshold_seconds"] == 60.0
    assert 0.0 <= facet["seconds_since_last_tick"] < 30.0


def test_sensor_runner_facet_stalled_when_stamp_is_stale(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stamp older than the stall threshold reads ``stalled: true``.

    The facet derives staleness live from the stamp on every request —
    no watchdog-task involvement — so the external prober catches a
    stall even if the watchdog task itself died with the loop.
    """
    from datetime import UTC, datetime, timedelta

    import meho_backplane.checks.watchdog as watchdog

    monkeypatch.setattr(
        watchdog,
        "_LAST_TICK_COMPLETED_AT",
        datetime.now(UTC) - timedelta(seconds=120),
    )
    key = _make_rsa_keypair("kid-runner-stalled")
    token = _mint_token(key, sub="op-runner-stalled")
    _install_fake_vault(monkeypatch, version=1)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    facet = response.json()["sensor_runner"]
    assert facet["stalled"] is True
    assert facet["seconds_since_last_tick"] >= 120.0


def test_sensor_runner_facet_exposes_claim_staleness(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The facet carries ``seconds_since_last_claim`` from the claim stamp.

    #3010: a fresh tick stamp with a stale claim stamp is the
    stranded-advisory-lock signature — the loop completes every tick but
    never actually claims. The route must surface both numbers so an
    external prober can alert on the divergence the tick-only facet was
    structurally blind to.
    """
    from datetime import UTC, datetime, timedelta

    import meho_backplane.checks.watchdog as watchdog

    monkeypatch.setattr(
        watchdog,
        "_LAST_TICK_COMPLETED_AT",
        datetime.now(UTC) - timedelta(seconds=1),
    )
    monkeypatch.setattr(
        watchdog,
        "_LAST_CLAIM_AT",
        datetime.now(UTC) - timedelta(seconds=300),
    )
    key = _make_rsa_keypair("kid-runner-claim")
    token = _mint_token(key, sub="op-runner-claim")
    _install_fake_vault(monkeypatch, version=1)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    facet = response.json()["sensor_runner"]
    # Loop reads alive on the tick facet while the claim facet exposes
    # the starvation.
    assert facet["stalled"] is False
    assert 0.0 <= facet["seconds_since_last_tick"] < 30.0
    assert facet["seconds_since_last_claim"] >= 300.0


def test_sensor_runner_facet_absent_when_runner_disabled(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``SENSOR_RUNNER_ENABLED=false`` → ``sensor_runner: null``, never stalled.

    Acceptance criterion (#2763): a deliberately disabled runner must not
    read as stalled. The ancient stamp injected here would read as a
    deep stall on an enabled runner; with the runner disabled the facet
    is absent entirely.
    """
    from datetime import UTC, datetime, timedelta

    import meho_backplane.checks.watchdog as watchdog

    monkeypatch.setenv("SENSOR_RUNNER_ENABLED", "false")
    get_settings.cache_clear()
    monkeypatch.setattr(
        watchdog,
        "_LAST_TICK_COMPLETED_AT",
        datetime.now(UTC) - timedelta(hours=6),
    )
    key = _make_rsa_keypair("kid-runner-disabled")
    token = _mint_token(key, sub="op-runner-disabled")
    _install_fake_vault(monkeypatch, version=1)

    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        response = client.get(
            "/api/v1/health",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    assert response.json()["sensor_runner"] is None
