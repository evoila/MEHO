# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for VaultConnector — G0.2-T5 reference implementation + G0.6 refactor.

Coverage matrix:

* Importing ``connectors.vault`` registers ``VaultConnector`` against
  the **v2** registry under ``(product="vault", version="1.x",
  impl_id="vault")`` (the G0.6-T-Refactor-Vault flip from v1).
* ``VaultConnector.fingerprint(target)`` returns a
  :class:`FingerprintResult` with ``vendor="hashicorp"`` and
  ``product="vault"``; the ``version`` field is populated from the
  ``/v1/sys/health`` payload.
* ``VaultConnector.probe(target)`` returns ``ok=True`` for a reachable
  unsealed Vault and ``ok=False`` for unreachable / sealed /
  uninitialised Vault; the ``reason`` field carries the same
  structured strings the existing ``vault_readiness_probe`` tests
  assert on.
* ``VaultConnector.execute(target, "vault.kv.read", {"path": "..."})``
  flows through the G0.6 dispatcher and returns
  ``OperationResult(status="ok")`` with ``result["data"]`` carrying
  the secret payload and ``result["version"]`` carrying the KV v2
  metadata version. The handler raises on read/login failure; the
  dispatcher wraps the exception into a structured
  ``connector_error`` :class:`OperationResult` with
  ``extras["exception_class"]`` naming the failure shape.
* ``VaultConnector.execute(target, "vault.nonexistent.op", ...)``
  returns the **dispatcher's** structured ``unknown_op`` error shape
  (``extras["error_code"]="unknown_op"``,
  ``extras["known_op_count"]``); the in-handler ``known_ops`` list
  shape from the pre-refactor connector is gone — that responsibility
  moved to the meta-tools (G0.6-T8 #399).
* ``VaultConnector.execute`` with a missing ``path`` param returns the
  dispatcher's ``invalid_params`` error from the
  ``parameter_schema`` validator (``minLength=1`` /
  ``pattern="\\S"``), not from the handler.
* Login failures (unreachable, role-denied) surface as
  ``connector_error`` with the :class:`VaultClientError` subclass name
  in ``extras["exception_class"]``.
* Read failures (login ok, secret read raises) surface as
  ``connector_error`` with the non-VaultClientError exception class in
  ``extras["exception_class"]`` so the health route's class-name match
  routes them to the read-phase failure path.
* Malformed hvac payload (missing metadata/version keys) is a
  structured read-phase error (``KeyError`` in
  ``extras["exception_class"]``), not an unhandled exception.

Test isolation: the production code builds hvac clients through the
private ``_build_client`` helper (single seam). Tests monkey-patch
that helper to return a controllable fake — no real HTTP, no Vault
container.

The ``_clean_vault_registry`` fixture re-registers ``VaultConnector``
via the v2 entry before each test because
``test_connectors_registry_v2.py`` (alphabetically earlier) has an
autouse ``clear_registry()`` that empties both registry layers after
its last test, **and** registers the typed op so the dispatcher can
look up the descriptor row at execute time.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import hvac.exceptions
import pytest
import requests.exceptions
import structlog.testing

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.broadcast.events import classify_op
from meho_backplane.connectors import all_connectors_v2
from meho_backplane.connectors.registry import (
    clear_registry,
    list_connector_impls,
    register_connector_v2,
)
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.vault import (
    VaultConnector,
    register_vault_typed_operations,
)
from meho_backplane.connectors.vault.ops import (
    _KV_OP_SPECS,
    VAULT_KV_WRITE_CAPABILITIES,
    _capabilities_grant_write,
    vault_kv_write_capability_preflight,
    vault_kv_write_target_path,
)
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._vendor_text import VENDOR_TEXT_WITHHELD
from meho_backplane.settings import get_settings

from ._vault_fakes import empty_list_404, install_fake_client, install_fake_vault

# Shared fake for hvac's non-200 health response (standby / active-perf-standby).
# Defined once here to avoid duplicating the class body in every test that
# needs it.


class _StandbyResponse:
    status_code = 429


# ---------------------------------------------------------------------------
# Registry + dispatcher isolation
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clean_vault_registry() -> Iterator[None]:
    """Re-register VaultConnector (v2) + reset the dispatcher caches.

    ``test_connectors_registry_v2.py`` and other earlier-alphabetised
    test files clear both registry layers after their tests via their
    own autouse fixtures. This fixture re-establishes the canonical
    v2 entry so the dispatcher's
    :func:`~meho_backplane.connectors.resolver.resolve_connector`
    finds :class:`VaultConnector` for vault targets. We also reset
    the dispatcher's handler-import and connector-instance caches so
    tests that re-register connector classes between functions don't
    inherit a stale instance.
    """
    clear_registry()
    register_connector_v2(
        product="vault",
        version="1.x",
        impl_id="vault",
        cls=VaultConnector,
    )
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()
    clear_registry()


# ---------------------------------------------------------------------------
# Settings env
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin env vars needed by Settings / VaultConnector."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Typed-op registration fixture
# ---------------------------------------------------------------------------


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so ``register_typed_operation`` doesn't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def _registered_vault_typed_ops(
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[None]:
    """Upsert the Vault typed-op descriptor rows for tests that drive ``execute``.

    The autouse ``_default_database_url`` conftest fixture has already
    migrated the SQLite database to head, so the
    ``endpoint_descriptor`` and ``operation_group`` tables exist.
    """
    await register_vault_typed_operations(embedding_service=stub_embedding_service)
    yield


def _make_target() -> None:
    """probe()/fingerprint() read Vault params from settings, not the
    target — G0.3 #224 dropped the per-connector target stub and G0.8-T3
    #629 typed these methods against ``Target | None``. Tests pass None.
    """
    return None


def _make_operator(jwt: str = "fake.jwt.value") -> Operator:
    """A request-scoped operator carrying the bearer token the vault
    handlers forward to Vault's JWT/OIDC auth (G0.8-T3 #629). Replaces
    the pre-#224 ``VaultTarget(raw_jwt=...)`` stub — the token is
    request-scoped operator context, never persisted target config.
    """
    return Operator(
        sub="test-operator",
        name=None,
        email=None,
        raw_jwt=jwt,
        tenant_id=UUID(int=0),
        tenant_role=TenantRole.OPERATOR,
    )


async def _dispatch_vault(
    op_id: str,
    params: dict[str, Any],
    *,
    jwt: str = "fake.jwt.value",
    approved: bool = True,
) -> OperationResult:
    """Dispatch a vault op through the real operator-aware path.

    Mirrors how ``/api/v1/operations/call`` and the MCP
    ``call_operation`` meta-tool reach the vault handlers: a real
    :class:`Operator` is threaded by the dispatcher, the connector is
    resolved by ``connector_id``, ``target`` is ``None`` (vault
    connection params come from settings). The handler reads the JWT
    from ``operator.raw_jwt`` — exactly the contract #629 establishes.

    ``approved`` threads the dispatcher's ``_approved`` resume-path flag
    (default ``True`` here). The mutating KV ops register
    ``requires_approval=True`` (G3.15-T1 #1409), so without it the
    policy gate would park the call at ``awaiting_approval`` and the
    handler→hvac contract these tests assert would never run. The
    parking behaviour itself is covered by ``test_approval_queue.py``;
    these tests exercise the handler as the approval-resume path does.
    """
    return await dispatch(
        operator=_make_operator(jwt),
        connector_id="vault-1.x",
        op_id=op_id,
        target=None,
        params=params,
        _approved=approved,
    )


# ---------------------------------------------------------------------------
# Registry acceptance criteria
# ---------------------------------------------------------------------------


def test_importing_vault_package_registers_vault_connector_v2() -> None:
    """Importing connectors.vault registers VaultConnector under the v2 natural key.

    The G0.6-T-Refactor-Vault flip moved the registration from the v1
    single-product surface to the v2 three-tuple key. The connector's
    class attributes (``product`` / ``version`` / ``impl_id``) match
    the registered key so the dispatcher's
    ``parse_connector_id("vault-1.x")`` lookup hits this row.
    """
    expected_key = ("vault", "1.x", "vault")
    assert expected_key in all_connectors_v2()
    assert all_connectors_v2()[expected_key] is VaultConnector
    assert expected_key in list_connector_impls()


def test_vault_connector_class_attributes_advertise_v2_key() -> None:
    """The connector class attributes match the v2 registry key.

    ``Connector._dispatcher_connector_id()`` reads these attributes
    to encode the dispatcher's ``connector_id`` string; the v2
    registry key must mirror them so the natural-key lookup hits
    the registered row.
    """
    assert VaultConnector.product == "vault"
    assert VaultConnector.version == "1.x"
    assert VaultConnector.impl_id == "vault"


# ---------------------------------------------------------------------------
# fingerprint
# ---------------------------------------------------------------------------


async def test_fingerprint_returns_hashicorp_vault_with_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = install_fake_client(
        monkeypatch,
        health_payload={
            "initialized": True,
            "sealed": False,
            "version": "1.18.0",
            "build_date": "2025-01-01",
            "cluster_id": "abc123",
            "cluster_name": "meho-vault",
        },
    )
    connector = VaultConnector()
    result = await connector.fingerprint(_make_target())

    assert result.vendor == "hashicorp"
    assert result.product == "vault"
    assert result.version == "1.18.0"
    assert result.build == "2025-01-01"
    assert result.reachable is True
    assert result.probe_method == "GET /v1/sys/health"
    assert result.extras["cluster_id"] == "abc123"
    assert result.extras["cluster_name"] == "meho-vault"
    assert fake.sys.read_calls == [{"method": "GET"}]


async def test_fingerprint_names_openbao_when_enterprise_key_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenBao 2.x health has no ``enterprise`` key; HashiCorp always has it."""
    install_fake_client(
        monkeypatch,
        health_payload={"initialized": True, "sealed": False, "version": "2.1.0"},
    )
    result = await VaultConnector().fingerprint(_make_target())

    assert result.vendor == "openbao"
    assert result.product == "openbao"
    assert result.version == "2.1.0"


@pytest.mark.parametrize(
    "payload",
    [
        {"version": "2.2.0", "enterprise": False},
        {"version": "1.18.0", "enterprise": False},
        {"version": "1.15.0"},
        {"version": "not-a-version"},
        {"sealed": False},
    ],
)
async def test_fingerprint_stays_hashicorp_vault(
    monkeypatch: pytest.MonkeyPatch,
    payload: dict[str, object],
) -> None:
    """The ``enterprise`` key, a version below 2.0, or no usable version is not OpenBao."""
    install_fake_client(monkeypatch, health_payload=payload)
    result = await VaultConnector().fingerprint(_make_target())

    assert result.vendor == "hashicorp"
    assert result.product == "vault"


async def test_fingerprint_version_none_for_non_200_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-dict health payload (hvac standby response) → version=None."""
    install_fake_client(monkeypatch, health_payload=_StandbyResponse())
    result = await VaultConnector().fingerprint(_make_target())

    assert result.vendor == "hashicorp"
    assert result.version is None
    assert result.reachable is True


# ---------------------------------------------------------------------------
# probe
# ---------------------------------------------------------------------------


async def test_probe_returns_ok_for_unsealed_vault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_fake_client(
        monkeypatch,
        health_payload={"initialized": True, "sealed": False, "standby": False},
    )
    result = await VaultConnector().probe(_make_target())

    assert result.ok is True
    assert result.reason == "sealed=False"


@pytest.mark.parametrize(
    "health_payload,expected_reason",
    [
        ({"initialized": True, "sealed": True}, "sealed"),
        ({"initialized": False, "sealed": False}, "uninitialized"),
    ],
    ids=["sealed", "uninitialized"],
)
async def test_probe_returns_ok_false_for_unhealthy_vault(
    monkeypatch: pytest.MonkeyPatch,
    health_payload: dict[str, Any],
    expected_reason: str,
) -> None:
    install_fake_client(monkeypatch, health_payload=health_payload)
    result = await VaultConnector().probe(_make_target())

    assert result.ok is False
    assert result.reason == expected_reason


async def test_probe_returns_ok_true_for_standby_vault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_fake_client(monkeypatch, health_payload=_StandbyResponse())
    result = await VaultConnector().probe(_make_target())

    assert result.ok is True
    assert result.reason == "http_429"


async def test_probe_returns_ok_false_when_vault_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_fake_client(
        monkeypatch,
        health_exc=requests.exceptions.ConnectionError("dns failure"),
    )
    result = await VaultConnector().probe(_make_target())

    assert result.ok is False
    assert result.reason is not None
    assert result.reason.startswith("unreachable: ConnectionError")


# ---------------------------------------------------------------------------
# execute — delegates to the G0.6 dispatcher
# ---------------------------------------------------------------------------


async def test_execute_unknown_op_returns_dispatcher_unknown_op_shape(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """Unknown op_id surfaces the dispatcher's structured ``unknown_op``.

    Post-G0.6-T-Refactor-Vault, the in-connector ``known_ops`` listing
    moved to the meta-tools (G0.6-T8 #399); the dispatcher's
    ``unknown_op`` shape carries only the count, not the enumeration.
    """
    install_fake_client(monkeypatch)
    result = await _dispatch_vault("vault.nonexistent.op", {})

    assert result.status == "error"
    assert "vault.nonexistent.op" in (result.error or "")
    assert result.extras.get("error_code") == "unknown_op"
    assert "known_op_count" in result.extras
    # The known_op_count reflects the descriptors registered for the
    # (product="vault", version="1.x", impl_id="vault") triple -- the
    # full KV-v2 group (read, list, put, versions, delete) from the
    # G3.3-T1 typed-op upsert.
    assert result.extras["known_op_count"] >= 5


# ---------------------------------------------------------------------------
# execute — vault.kv.read happy path
# ---------------------------------------------------------------------------


async def test_execute_vault_kv_read_returns_secret_data(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    fake = install_fake_client(
        monkeypatch,
        secret={"username": "demo", "region": "eu-central-1"},
        kv_version=7,
    )
    result = await _dispatch_vault(
        "vault.kv.read",
        {"path": "meho/test/federation"},
        jwt="op-jwt",
    )

    assert result.status == "ok", result.error
    # The handler returns ``{"data": <secret>, "version": <int|None>}``;
    # the dispatcher's PassThroughReducer lands it as result.result, with
    # the key names and without the values.
    assert isinstance(result.result, dict)
    assert result.result["data"] == {
        "username": "[REDACTED:secret_value]",
        "region": "[REDACTED:secret_value]",
    }
    assert result.result["version"] == 7
    assert fake.auth.jwt.login_calls == [
        {"role": "meho-mcp", "jwt": "op-jwt", "path": "jwt"},
    ]
    # Mount defaults to "secret" when the caller omits it — the
    # path-only call site keeps working unchanged. The path is
    # mount-relative ("meho/test/federation", not "secret/meho/…"); a
    # mount-included path is rejected by the #1755 path-shape guard
    # (test_execute_kv_op_mount_included_path_returns_path_shape_error).
    assert fake.secrets.kv.v2.read_calls == [
        {"path": "meho/test/federation", "mount_point": "secret"},
    ]
    assert fake.auth.token.revoke_calls == 1


async def test_execute_vault_kv_read_honors_explicit_mount(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """An explicit ``mount`` is forwarded as hvac's ``mount_point``.

    This is the load-bearing case for Initiative #366: the consumer
    wrappers address secrets as ``<mount> <path>`` so they can read
    arbitrary mounts (retiring ``scripts/_secret-read.sh``, which
    derived the mount from the path's first segment). Without mount
    forwarding on ``vault.kv.read`` the wrapper goal is unmet.
    """
    fake = install_fake_client(monkeypatch, secret={"k": "v"})
    result = await _dispatch_vault(
        "vault.kv.read",
        {"mount": "kv-prod", "path": "team/api"},
    )

    assert result.status == "ok", result.error
    assert fake.secrets.kv.v2.read_calls == [
        {"path": "team/api", "mount_point": "kv-prod"},
    ]


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"path": ""},
        {"path": "   "},
        {"mount": "   ", "path": "p"},
        {"mount": "secret/data", "path": "p"},
    ],
    ids=[
        "missing",
        "empty-string",
        "whitespace-only",
        "mount-whitespace-only",
        "mount-with-slash",
    ],
)
async def test_execute_vault_kv_read_invalid_path_returns_dispatcher_error(
    monkeypatch: pytest.MonkeyPatch,
    params: dict[str, Any],
    _registered_vault_typed_ops: None,
) -> None:
    """Bad ``path`` or ``mount`` → dispatcher's ``invalid_params``.

    The pre-G0.6 handler ran the validation inline (``isinstance``
    + ``strip``); post-refactor, the dispatcher's
    :class:`Draft202012Validator` enforces ``minLength=1`` /
    ``pattern="\\S"`` for ``path`` from the registered
    parameter_schema. ``mount`` is the shared optional fragment whose
    ``pattern="^(?=.*\\S)[^/]+$"`` rejects an all-whitespace value
    (which would otherwise ``.strip()`` to an empty mount and degrade
    to a runtime ``connector_error``) and a slash-bearing value
    (``"secret/data"``) at validation time. The non-string ``path``
    case (``{"path": 123}``) is covered by the schema's
    ``"type": "string"`` constraint and lands in the same
    ``invalid_params`` shape.
    """
    install_fake_client(monkeypatch)
    result = await _dispatch_vault("vault.kv.read", params)

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_params:")
    assert result.extras.get("error_code") == "invalid_params"
    assert isinstance(result.extras.get("validation_errors"), list)
    assert result.extras["validation_errors"]


async def test_execute_vault_kv_read_non_string_path_returns_dispatcher_error(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """A non-string ``path`` hits the schema's ``"type": "string"`` constraint."""
    install_fake_client(monkeypatch)
    result = await _dispatch_vault("vault.kv.read", {"path": 123})

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_params:")
    assert result.extras.get("error_code") == "invalid_params"


# ---------------------------------------------------------------------------
# execute — login failures (VaultClientError subclass)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "login_exc,expected_exc_class",
    [
        (requests.exceptions.ConnectionError("no route"), "VaultUnreachableError"),
        (hvac.exceptions.Forbidden("role denied"), "VaultRoleDeniedError"),
    ],
    ids=["unreachable", "role-denied"],
)
async def test_execute_login_failure_surfaces_vault_client_error_class(
    monkeypatch: pytest.MonkeyPatch,
    login_exc: Exception,
    expected_exc_class: str,
    _registered_vault_typed_ops: None,
) -> None:
    """Login failure → dispatcher's ``connector_error`` with the VaultClientError class name.

    The pre-G0.6 handler caught :class:`VaultClientError` and surfaced
    ``extras["phase"]="login"`` + ``extras["exc_type"]``; post-refactor
    the handler raises and the dispatcher's ``connector_error`` branch
    records ``extras["exception_class"]``. Callers that need to render
    a login-vs-read distinction string-match the class name against
    the known VaultClientError subclass set.
    """
    install_fake_client(monkeypatch, login_exc=login_exc)
    result = await _dispatch_vault(
        "vault.kv.read",
        {"path": "some/path"},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_error:")
    assert result.extras.get("error_code") == "connector_error"
    assert result.extras.get("exception_class") == expected_exc_class


# ---------------------------------------------------------------------------
# execute — read failures (non-VaultClientError exception)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "read_exc,expected_exc_class",
    [
        (RuntimeError("secret missing"), "RuntimeError"),
        (KeyError("data"), "KeyError"),
    ],
    ids=["runtime-error", "malformed-payload"],
)
async def test_execute_read_failure_surfaces_non_vault_client_error_class(
    monkeypatch: pytest.MonkeyPatch,
    read_exc: Exception,
    expected_exc_class: str,
    _registered_vault_typed_ops: None,
) -> None:
    """Read-phase exception → ``connector_error`` with the raised class name.

    The health route distinguishes "login phase" (VaultClientError
    subclass name) from "read phase" (anything else); this test pins
    the contract by exercising both common read-phase failure shapes.
    """
    install_fake_client(monkeypatch, read_exc=read_exc)
    result = await _dispatch_vault(
        "vault.kv.read",
        {"path": "some/path"},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_error:")
    assert result.extras.get("error_code") == "connector_error"
    assert result.extras.get("exception_class") == expected_exc_class


# ---------------------------------------------------------------------------
# G3.3-T1 — vault.kv.list / put / versions / delete
# ---------------------------------------------------------------------------


async def test_execute_vault_kv_list_returns_key_names(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    fake = install_fake_client(monkeypatch, keys=["api-key", "db/"])
    result = await _dispatch_vault(
        "vault.kv.list",
        {"path": "meho/test"},
        jwt="op-jwt",
    )

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["keys"] == ["api-key", "db/"]
    # Mount defaults to "secret" when the caller omits it.
    assert fake.secrets.kv.v2.list_calls == [
        {"path": "meho/test", "mount_point": "secret"},
    ]


async def test_execute_vault_kv_list_honors_explicit_mount(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    fake = install_fake_client(monkeypatch, keys=["x"])
    result = await _dispatch_vault(
        "vault.kv.list",
        {"mount": "kv-prod", "path": "team"},
    )

    assert result.status == "ok", result.error
    assert fake.secrets.kv.v2.list_calls == [
        {"path": "team", "mount_point": "kv-prod"},
    ]


async def test_execute_vault_kv_list_empty_folder_returns_empty_keys(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """Vault answers a LIST on an empty folder with a 404 and no error (#5231).

    hvac raises that 404 as ``InvalidPath``. It means "no keys here", so
    the op returns ``status: ok`` with an empty key list, not an error.
    """
    install_fake_client(monkeypatch, list_exc=empty_list_404())
    result = await _dispatch_vault("vault.kv.list", {"path": "meho/new-folder"})

    assert result.status == "ok", result.error
    assert result.result == {"keys": []}


async def test_execute_vault_kv_list_forbidden_stays_an_error(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """A permission denial on LIST is still an error, not an empty list."""
    install_fake_client(monkeypatch, list_exc=hvac.exceptions.Forbidden("permission denied"))
    result = await _dispatch_vault("vault.kv.list", {"path": "meho/locked"})

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_vault_forbidden")


async def test_execute_vault_kv_put_writes_new_version(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    fake = install_fake_client(monkeypatch, kv_version=4)
    result = await _dispatch_vault(
        "vault.kv.put",
        {"path": "meho/test", "data": {"token": "s3cr3t"}, "cas": 4},
        jwt="op-jwt",
    )

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["version"] == 5
    assert fake.secrets.kv.v2.put_calls == [
        {
            "path": "meho/test",
            "secret": {"token": "s3cr3t"},
            "cas": 4,
            "mount_point": "secret",
        },
    ]


@pytest.mark.parametrize(
    "op_id,params",
    [
        ("vault.kv.put", {"path": "p", "data": {"k": "v"}}),
        ("vault.kv.patch", {"path": "p", "data": {"k": "v"}}),
        ("vault.kv.delete", {"path": "p", "versions": [1]}),
    ],
    ids=["put", "patch", "delete"],
)
async def test_execute_mutating_kv_op_parks_without_approval(
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
    params: dict[str, Any],
    _registered_vault_typed_ops: None,
) -> None:
    """A human principal hitting a mutating KV op is parked, not executed.

    End-to-end proof that ``requires_approval=True`` (G3.15-T1 #1409) is
    live on the registered descriptor: dispatching without the
    approval-resume flag routes the call to the approval queue
    (``awaiting_approval``) per G11.7-T1 (#1401) rather than reaching
    hvac. The handler's ``*_calls`` log stays empty — the write never
    ran.
    """
    fake = install_fake_client(monkeypatch)
    # The park-time preflight must see a write grant, or the park is
    # refused before any row is written (#3542).
    fake.sys.default_capabilities = ["create", "read", "update"]
    result = await _dispatch_vault(op_id, params, approved=False)

    assert result.status == "awaiting_approval", result.error
    kv = fake.secrets.kv.v2
    assert kv.put_calls == []
    assert kv.patch_calls == []
    assert kv.delete_calls == []


async def test_execute_vault_kv_put_cas_omitted_passes_none(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """No ``cas`` ⇒ hvac called with ``cas=None`` (unconditional write)."""
    fake = install_fake_client(monkeypatch)
    result = await _dispatch_vault(
        "vault.kv.put",
        {"path": "meho/test", "data": {"k": "v"}},
    )

    assert result.status == "ok", result.error
    assert fake.secrets.kv.v2.put_calls[0]["cas"] is None


@pytest.mark.parametrize(
    "params",
    [{"path": "p"}, {"data": {"k": "v"}}, {"path": "p", "data": {}}],
    ids=["missing-data", "missing-path", "empty-data"],
)
async def test_execute_vault_kv_put_invalid_params_returns_dispatcher_error(
    monkeypatch: pytest.MonkeyPatch,
    params: dict[str, Any],
    _registered_vault_typed_ops: None,
) -> None:
    """Schema enforces ``required`` path+data and ``minProperties`` on data."""
    install_fake_client(monkeypatch)
    result = await _dispatch_vault("vault.kv.put", params)

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_params:")
    assert result.extras.get("error_code") == "invalid_params"


async def test_execute_vault_kv_patch_merges_fields(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """``vault.kv.patch`` forwards the merge fields to hvac's ``patch``."""
    fake = install_fake_client(monkeypatch, kv_version=4)
    result = await _dispatch_vault(
        "vault.kv.patch",
        {"path": "meho/test", "data": {"token": "rotated"}},
        jwt="op-jwt",
    )

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["version"] == 5
    assert fake.secrets.kv.v2.patch_calls == [
        {
            "path": "meho/test",
            "secret": {"token": "rotated"},
            "mount_point": "secret",
        },
    ]


async def test_execute_vault_kv_patch_honors_explicit_mount(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    fake = install_fake_client(monkeypatch)
    result = await _dispatch_vault(
        "vault.kv.patch",
        {"mount": "kv-prod", "path": "team", "data": {"k": "v"}},
    )

    assert result.status == "ok", result.error
    assert fake.secrets.kv.v2.patch_calls == [
        {"path": "team", "secret": {"k": "v"}, "mount_point": "kv-prod"},
    ]


@pytest.mark.parametrize(
    "params",
    [
        {"path": "p"},
        {"data": {"k": "v"}},
        {"path": "p", "data": {}},
        {"path": "p", "data": {"k": "v"}, "cas": 1},
        {"path": "p", "data": {"token": None}},
        {"path": "p", "data": {"keep": "v", "drop": None}},
        {"path": "p", "data": {"creds": {"old": None}}},
        {"path": "p", "data": {"items": [1, None]}},
    ],
    ids=[
        "missing-data",
        "missing-path",
        "empty-data",
        "rejects-cas",
        "rejects-null-value",
        "rejects-null-among-non-null",
        "rejects-nested-object-null",
        "rejects-nested-array-null",
    ],
)
async def test_execute_vault_kv_patch_invalid_params_returns_dispatcher_error(
    monkeypatch: pytest.MonkeyPatch,
    params: dict[str, Any],
    _registered_vault_typed_ops: None,
) -> None:
    """Schema enforces required path+data, minProperties, rejects ``cas`` and null values.

    hvac's ``patch`` exposes no ``cas`` guard (it issues its own
    internal read+write), so the schema's ``additionalProperties=False``
    turns a stray ``cas`` into an ``invalid_params`` error rather than
    silently dropping it.

    A ``null`` data value is also rejected: hvac's ``patch`` uses JSON
    Merge Patch (RFC 7396), under which ``null`` *deletes* the key. The
    op is documented add/overwrite-only, so the ``data`` schema pins each
    value to a *recursive* non-null subschema and a ``null`` surfaces as
    ``invalid_params`` before it can silently delete a secret field. The
    recursion matters because RFC 7396 merges nested objects too: a
    nested ``null`` (``{"creds": {"old": None}}``) or an array element
    ``null`` (``{"items": [1, None]}``) is rejected just like a
    top-level one.
    """
    install_fake_client(monkeypatch)
    result = await _dispatch_vault("vault.kv.patch", params)

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_params:")
    assert result.extras.get("error_code") == "invalid_params"


def test_vault_kv_patch_schema_rejects_null_data_value() -> None:
    """Schema-level guard: a ``null`` ``data`` value fails validation.

    Asserts the contract directly against
    :data:`VAULT_KV_PATCH_PARAMETER_SCHEMA` so it holds independently of
    the dispatcher wiring. A non-null value of the same shape validates;
    swapping it for ``null`` does not — matching the add/overwrite-only
    docs (a JSON-Merge-Patch ``null`` would otherwise delete the key).
    """
    from jsonschema import Draft202012Validator

    from meho_backplane.connectors.vault.ops import VAULT_KV_PATCH_PARAMETER_SCHEMA

    validator = Draft202012Validator(VAULT_KV_PATCH_PARAMETER_SCHEMA)

    assert validator.is_valid({"path": "meho/test", "data": {"token": "v"}})
    assert not validator.is_valid({"path": "meho/test", "data": {"token": None}})


def test_vault_kv_patch_schema_rejects_nested_null_data_value() -> None:
    """Schema-level guard: a ``null`` *nested* in ``data`` fails validation.

    RFC 7396 JSON Merge Patch — which hvac's ``patch`` uses — recurses,
    so ``{"creds": {"old": null}}`` deletes the nested ``old`` key just
    like a top-level ``null`` would. The ``data`` schema therefore
    constrains values with a *recursive* non-null subschema
    (``$defs/nonNullJsonValue``): a ``null`` at any object/array nesting
    depth must fail validation, while equivalent non-null nested
    structures still validate. Without this, the top-level-only guard
    would let a nested ``null`` reach Vault and silently delete a field —
    the exact contract gap #1435 was filed to close.
    """
    from jsonschema import Draft202012Validator

    from meho_backplane.connectors.vault.ops import VAULT_KV_PATCH_PARAMETER_SCHEMA

    validator = Draft202012Validator(VAULT_KV_PATCH_PARAMETER_SCHEMA)

    # Non-null nested object/array structures validate.
    assert validator.is_valid({"path": "meho/test", "data": {"creds": {"user": "u", "pass": "p"}}})
    assert validator.is_valid({"path": "meho/test", "data": {"items": [1, "two", True]}})
    assert validator.is_valid({"path": "meho/test", "data": {"a": {"b": {"c": "deep"}}}})

    # A null anywhere in the nested structure is rejected.
    assert not validator.is_valid({"path": "meho/test", "data": {"creds": {"old": None}}})
    assert not validator.is_valid({"path": "meho/test", "data": {"items": [1, None]}})
    assert not validator.is_valid({"path": "meho/test", "data": {"a": {"b": {"c": None}}}})


async def test_execute_vault_kv_versions_returns_metadata(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    fake = install_fake_client(
        monkeypatch,
        kv_version=3,
        versions_meta={
            "1": {"created_time": "2026-01-01T00:00:00Z", "destroyed": False},
            "3": {"created_time": "2026-03-01T00:00:00Z", "destroyed": False},
        },
    )
    result = await _dispatch_vault(
        "vault.kv.versions",
        {"path": "meho/test"},
    )

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["current_version"] == 3
    assert set(result.result["versions"]) == {"1", "3"}
    assert fake.secrets.kv.v2.versions_calls == [
        {"path": "meho/test", "mount_point": "secret"},
    ]


async def test_execute_vault_kv_delete_soft_deletes_versions(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    fake = install_fake_client(monkeypatch)
    result = await _dispatch_vault(
        "vault.kv.delete",
        {"path": "meho/test", "versions": [2, 3]},
        jwt="op-jwt",
    )

    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["deleted_versions"] == [2, 3]
    assert fake.secrets.kv.v2.delete_calls == [
        {"path": "meho/test", "versions": [2, 3], "mount_point": "secret"},
    ]


@pytest.mark.parametrize(
    "params",
    [{"path": "p"}, {"path": "p", "versions": []}, {"versions": [1]}],
    ids=["missing-versions", "empty-versions", "missing-path"],
)
async def test_execute_vault_kv_delete_invalid_params_returns_dispatcher_error(
    monkeypatch: pytest.MonkeyPatch,
    params: dict[str, Any],
    _registered_vault_typed_ops: None,
) -> None:
    """Schema enforces ``required`` path+versions and ``minItems`` on versions."""
    install_fake_client(monkeypatch)
    result = await _dispatch_vault("vault.kv.delete", params)

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("invalid_params:")
    assert result.extras.get("error_code") == "invalid_params"


@pytest.mark.parametrize(
    "op_id,params,exc_kwarg",
    [
        ("vault.kv.list", {"path": "p"}, "list_exc"),
        ("vault.kv.put", {"path": "p", "data": {"k": "v"}}, "put_exc"),
        ("vault.kv.patch", {"path": "p", "data": {"k": "v"}}, "patch_exc"),
        ("vault.kv.versions", {"path": "p"}, "versions_exc"),
        ("vault.kv.delete", {"path": "p", "versions": [1]}, "delete_exc"),
    ],
    ids=["list", "put", "patch", "versions", "delete"],
)
async def test_execute_kv_ops_vault_error_envelope_surfaces_connector_error(
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
    params: dict[str, Any],
    exc_kwarg: str,
    _registered_vault_typed_ops: None,
) -> None:
    """A Vault-side raise on any KV-v2 verb → structured connector_error.

    Mirrors the ``vault.kv.read`` read-phase contract: the handler
    raises, the dispatcher wraps it with ``extras.exception_class``.
    """
    install_fake_client(
        monkeypatch,
        **{exc_kwarg: RuntimeError("permission denied")},
    )
    result = await _dispatch_vault(op_id, params)

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_error:")
    assert result.extras.get("error_code") == "connector_error"
    assert result.extras.get("exception_class") == "RuntimeError"


async def test_execute_vault_kv_list_malformed_payload_is_structured_error(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """A malformed hvac list payload → structured connector_error, not ``[]``."""
    fake = install_fake_client(monkeypatch)

    def _bad_list(path: str, mount_point: str = "secret", **_kw: Any) -> dict[str, Any]:
        return {"data": {}}  # missing "keys"

    monkeypatch.setattr(fake.secrets.kv.v2, "list_secrets", _bad_list)
    result = await _dispatch_vault("vault.kv.list", {"path": "p"})

    assert result.status == "error"
    assert result.extras.get("error_code") == "connector_error"
    assert result.extras.get("exception_class") == "VaultListAnswerError"


# ---------------------------------------------------------------------------
# Mount-included path-shape guard (#1755)
# ---------------------------------------------------------------------------

#: Each KV-v2 verb with a ``path`` that re-includes the default
#: ``"secret/"`` mount segment — the mount-double-prefix mistake the
#: guard rejects. One row per op so a regression on any single handler's
#: extraction call surfaces independently.
_MOUNT_PREFIXED_PATH_CASES: list[tuple[str, dict[str, Any]]] = [
    ("vault.kv.read", {"path": "secret/meho/test/federation"}),
    ("vault.kv.list", {"path": "secret/meho/test"}),
    ("vault.kv.put", {"path": "secret/meho/test", "data": {"k": "v"}}),
    ("vault.kv.patch", {"path": "secret/meho/test", "data": {"k": "v"}}),
    ("vault.kv.versions", {"path": "secret/meho/test"}),
    ("vault.kv.delete", {"path": "secret/meho/test", "versions": [1]}),
    ("vault.kv.metadata.delete", {"path": "secret/meho/test"}),
]

#: The KV-v2 verbs whose tags or pin mark them as sending a secret, so the
#: dispatcher withholds their error text (#4854).
_SECRET_TEXT_WITHHELD_OPS = frozenset(
    {"vault.kv.read", "vault.kv.list", "vault.kv.put", "vault.kv.patch"}
)


@pytest.mark.parametrize(
    "op_id,params",
    _MOUNT_PREFIXED_PATH_CASES,
    ids=[op_id for op_id, _ in _MOUNT_PREFIXED_PATH_CASES],
)
async def test_execute_kv_op_mount_included_path_returns_path_shape_error(
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
    params: dict[str, Any],
    _registered_vault_typed_ops: None,
) -> None:
    """A ``path`` re-including the mount segment → ``VaultPathShapeError``, no hvac call.

    Regression for #1755: hvac addresses a KV-v2 secret as
    ``v1/<mount>/data/<path>``, so a caller that passes
    ``path="secret/meho/…"`` with the default ``mount="secret"`` doubles
    the mount to ``v1/secret/data/secret/meho/…`` — an opaque ``Forbidden``
    403 indistinguishable from a real permission denial. The shared
    extractor rejects the mount-double-prefix *before* the Vault round-trip
    (and before the tenant-scope guard), so the dispatcher surfaces a
    structured ``connector_error`` with ``exception_class="VaultPathShapeError"``
    rather than the doubled-path 403.
    """
    fake = install_fake_client(monkeypatch)
    result = await _dispatch_vault(op_id, params)

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_error:")
    assert result.extras.get("error_code") == "connector_error"
    assert result.extras.get("exception_class") == "VaultPathShapeError"

    # The message names the mistake (the mount segment) and the
    # mount-relative form to use instead — an actionable error, not an
    # opaque 403 (docs/codebase/error-message-shape.md). For an op that
    # sends or holds a secret (a ``secret`` tag or a ``credential_write``
    # pin) the dispatcher withholds the error text (#4854); the class above
    # still names the mistake.
    message = result.extras.get("exception_message", "")
    if op_id in _SECRET_TEXT_WITHHELD_OPS:
        assert message == VENDOR_TEXT_WITHHELD
    else:
        assert "secret/" in message
        assert "mount-relative" in message

    # hvac is never reached: no JWT/OIDC login, and the verb's own call
    # log stays empty. The guard short-circuits ahead of every Vault call.
    assert fake.auth.jwt.login_calls == []
    kv = fake.secrets.kv.v2
    assert kv.read_calls == []
    assert kv.list_calls == []
    assert kv.put_calls == []
    assert kv.patch_calls == []
    assert kv.versions_calls == []
    assert kv.delete_calls == []
    assert kv.metadata_delete_calls == []


async def test_execute_kv_op_mount_included_path_honors_explicit_non_default_mount(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """The guard keys off the *supplied* mount, not the literal ``"secret"``.

    A non-default ``mount="kv-prod"`` with ``path="kv-prod/team"`` is the
    same doubled-prefix mistake and is rejected the same way; the message
    names the supplied mount and the mount-relative remainder.

    It uses ``vault.kv.versions``: ``vault.kv.read`` carries a ``secret``
    tag, so the dispatcher withholds its error text (#4854).
    """
    fake = install_fake_client(monkeypatch)
    result = await _dispatch_vault(
        "vault.kv.versions",
        {"mount": "kv-prod", "path": "kv-prod/team/api-key"},
    )

    assert result.status == "error"
    assert result.extras.get("exception_class") == "VaultPathShapeError"
    message = result.extras.get("exception_message", "")
    assert "kv-prod/" in message
    assert "'team/api-key'" in message
    assert fake.auth.jwt.login_calls == []
    assert fake.secrets.kv.v2.versions_calls == []


async def test_execute_kv_op_path_equal_to_mount_is_not_rejected(
    monkeypatch: pytest.MonkeyPatch,
    _registered_vault_typed_ops: None,
) -> None:
    """A bare ``path == mount`` is a legitimate secret, not a doubled prefix.

    The guard fires only on the ``"<mount>/"`` prefix; a single-segment
    path that happens to equal the mount name (``path="secret"`` under
    ``mount="secret"``) addresses ``v1/secret/data/secret`` and is forwarded
    to hvac unchanged. Locks the boundary so the guard does not over-reject.
    """
    fake = install_fake_client(monkeypatch, secret={"k": "v"})
    result = await _dispatch_vault("vault.kv.read", {"path": "secret"})

    assert result.status == "ok", result.error
    assert fake.secrets.kv.v2.read_calls == [
        {"path": "secret", "mount_point": "secret"},
    ]


@pytest.mark.parametrize(
    "op_id,expected_class",
    [
        ("vault.kv.read", "credential_read"),
        ("vault.kv.list", "credential_read"),
        ("vault.kv.versions", "read"),
        # G11.7-T1 #1401 — ``vault.kv.put`` carries the secret ``data`` in
        # its request params, so it now classifies ``credential_write``
        # (aggregate-only broadcast) rather than plain ``write`` (which
        # broadcast the written secret in full). ``vault.kv.delete``
        # carries no secret and stays ``write``.
        ("vault.kv.put", "credential_write"),
        # G3.15-T1 #1409 — ``vault.kv.patch`` carries the merged fields in
        # its request params, same posture as ``vault.kv.put``, so it
        # classifies ``credential_write`` rather than falling through to
        # the ``.patch`` write-suffix (which would broadcast the partial
        # secret in full).
        ("vault.kv.patch", "credential_write"),
        ("vault.kv.delete", "write"),
        # #3424 — the permanent delete carries only mount + path.
        ("vault.kv.metadata.delete", "write"),
    ],
)
def test_kv_op_ids_classify_per_decision_3(op_id: str, expected_class: str) -> None:
    """The G6 broadcast classifier (op-id based, decision #3) tags the KV-v2 group.

    The shipped G0.6 substrate has no per-row ``op_class`` column on
    ``endpoint_descriptor``; decision #3 locks the sensitivity
    classifier on the op-id via ``_CREDENTIAL_READ_OPS`` /
    ``_CREDENTIAL_WRITE_OPS``. This pins the register-time contract the
    DoD asks for: ``vault.kv.read`` and ``vault.kv.list`` are
    ``credential_read`` (aggregate-only broadcast); ``vault.kv.versions``
    is a plain metadata ``read``; ``vault.kv.put`` is
    ``credential_write`` (its secret ``data`` is in params); the
    secret-free mutating verbs are ``write``.
    """
    assert classify_op(op_id) == expected_class


# ---------------------------------------------------------------------------
# Register-time safety / approval contract (G3.15-T1 #1409)
# ---------------------------------------------------------------------------

#: The KV-v2 ops that register ``requires_approval=True`` plus their
#: ``safety_level`` posture. ``vault.kv.read`` is one of them: it reads a
#: credential, so it is ``dangerous``. The reads that return no value are
#: excluded — they state ``requires_approval=False`` themselves.
_KV_APPROVAL_CONTRACT = {
    "vault.kv.read": "dangerous",
    "vault.kv.put": "dangerous",
    "vault.kv.patch": "dangerous",
    "vault.kv.delete": "dangerous",
    "vault.kv.metadata.delete": "destructive",
}


@pytest.mark.parametrize("op_id,expected_safety", sorted(_KV_APPROVAL_CONTRACT.items()))
def test_kv_mutating_ops_require_approval(op_id: str, expected_safety: str) -> None:
    """Mutating KV-v2 ops and the value read register ``requires_approval=True`` + their level.

    G3.15-T1 (#1409) flips ``vault.kv.put`` / ``vault.kv.delete`` to
    ``requires_approval=True`` and adds ``vault.kv.patch`` (also
    ``requires_approval=True``). The flag became meaningful once
    G11.7-T1 (#1401) routed human principals hitting a
    ``requires_approval`` op to the approval queue instead of
    hard-denying. Asserting against ``_KV_OP_SPECS`` pins the
    register-time contract without standing up a DB row.
    """
    by_id = {spec["op_id"]: spec for spec in _KV_OP_SPECS}
    spec = by_id[op_id]
    assert spec.get("requires_approval") is True, f"{op_id} must require approval"
    assert spec["safety_level"] == expected_safety, op_id


@pytest.mark.parametrize("op_id", ["vault.kv.list", "vault.kv.versions"])
def test_kv_read_ops_do_not_require_approval(op_id: str) -> None:
    """The KV-v2 reads that return no secret value state ``requires_approval=False``."""
    by_id = {spec["op_id"]: spec for spec in _KV_OP_SPECS}
    assert by_id[op_id]["requires_approval"] is False, op_id


def test_every_kv_spec_states_safety_level_and_requires_approval() -> None:
    """No KV spec may inherit a value from ``register_typed_operation``.

    The registrar splats each spec into the helper. A spec that leaves
    out one of the two keys would silently take the helper's default,
    so every spec must carry both.
    """
    levels = {"safe", "caution", "dangerous", "destructive"}
    for spec in _KV_OP_SPECS:
        assert spec["safety_level"] in levels, spec["op_id"]
        assert isinstance(spec["requires_approval"], bool), spec["op_id"]


# ---------------------------------------------------------------------------
# Park-time write-capability preflight (G0.20-T4 #1504)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("op_id", "params", "expected"),
    [
        # put / patch authorize on the data path.
        ("vault.kv.put", {"path": "meho/test/x"}, "secret/data/meho/test/x"),
        ("vault.kv.patch", {"mount": "kv", "path": "meho/y"}, "kv/data/meho/y"),
        # The handler-mirroring strip: leading slash + surrounding space.
        ("vault.kv.put", {"path": "  /meho/z  "}, "secret/data/meho/z"),
        # #3274: the version soft-delete authorizes on the DELETE path,
        # not the data path — mirroring hvac's POST <mount>/delete/<path>.
        ("vault.kv.delete", {"path": "meho/test/x"}, "secret/delete/meho/test/x"),
        ("vault.kv.delete", {"mount": "kv", "path": "meho/y"}, "kv/delete/meho/y"),
        # #3424: the permanent delete authorizes on the METADATA path.
        ("vault.kv.metadata.delete", {"path": "meho/test/x"}, "secret/metadata/meho/test/x"),
    ],
)
def test_write_target_path_renders_authorization_path(
    op_id: str, params: dict[str, Any], expected: str
) -> None:
    """The preflight probes the path the op authorizes against, per op-id.

    put/patch -> ``<mount>/data/<path>``; delete -> ``<mount>/delete/<path>``.
    """
    assert vault_kv_write_target_path(op_id, params) == expected


def test_write_capabilities_cover_every_write_op() -> None:
    """Every ``requires_approval`` KV write op has a capability requirement.

    ``vault.kv.generate`` is registered from its own module, not from
    ``_KV_OP_SPECS``, and it needs approval too, so it is added by name.
    """
    write_ops = {
        spec["op_id"]
        for spec in _KV_OP_SPECS
        if spec.get("requires_approval") is True and spec.get("effect") != "read"
    }
    write_ops.add("vault.kv.generate")
    assert write_ops == set(VAULT_KV_WRITE_CAPABILITIES)


@pytest.mark.asyncio
async def test_preflight_returns_none_for_non_write_op() -> None:
    """A read op is not covered — the preflight declines (no probe, no banner)."""
    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.read", {"path": "meho/x"}
    )
    assert result is None


@pytest.mark.asyncio
async def test_preflight_flags_will_be_denied_for_read_only_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A token with only ``read`` on the data path → ``will_be_denied=True``.

    Models the exact incident #1504 chases: the ``meho-mcp`` role grants
    read but no ``create``/``update`` on the write path. ``put`` needs
    both, so the preflight flags the write as one that Vault will deny —
    surfaced at park time instead of post-approval.
    """
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/test/x": ["read"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.put", {"path": "meho/test/x"}
    )

    assert result is not None
    assert result["check"] == "vault.capabilities-self"
    assert result["path"] == "secret/data/meho/test/x"
    assert result["required"] == ["create", "update"]
    assert result["granted"] == ["read"]
    assert result["will_be_denied"] is True
    assert result["principal_sub"] == "test-operator"
    # The probe queried capabilities-self (no token / accessor → self).
    assert fake.sys.get_capabilities_calls == [
        {"paths": ["secret/data/meho/test/x"], "token": None, "accessor": None}
    ]
    # No secret value is ever read — only the capability probe ran.
    assert fake.secrets.kv.v2.read_calls == []


@pytest.mark.asyncio
async def test_preflight_passes_for_role_with_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A token holding ``create``/``update`` on the path → ``will_be_denied=False``."""
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/test/x": ["create", "read", "update"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.put", {"path": "meho/test/x"}
    )

    assert result is not None
    assert result["will_be_denied"] is False


@pytest.mark.asyncio
async def test_preflight_delete_probes_delete_path_needs_only_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``vault.kv.delete`` probes ``update`` on the DELETE path, not data (#3274).

    hvac's ``delete_secret_versions`` POSTs to ``<mount>/delete/<path>`` and
    Vault authorizes it with ``update`` there — so the preflight must probe
    that path. A token holding ``update`` on ``secret/delete/meho/v`` passes;
    the old code probed ``secret/data/meho/v`` and would have missed the grant.
    """
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/delete/meho/v": ["read", "update"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.delete", {"path": "meho/v", "versions": [1]}
    )

    assert result is not None
    assert result["path"] == "secret/delete/meho/v"
    assert result["required"] == ["update"]
    assert result["will_be_denied"] is False
    # The probe queried the delete path, never the data path.
    assert fake.sys.get_capabilities_calls == [
        {"paths": ["secret/delete/meho/v"], "token": None, "accessor": None}
    ]


@pytest.mark.asyncio
async def test_preflight_delete_denied_when_only_data_path_granted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A grant on ``data/`` but not ``delete/`` flags the delete as denied (#3274).

    The regression this fix prevents: a token with ``update`` on the data
    path (but nothing on the delete path) would have falsely passed the old
    preflight, wasting a four-eyes approval on a delete Vault then rejects.
    """
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/v": ["create", "read", "update"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.delete", {"path": "meho/v", "versions": [1]}
    )

    assert result is not None
    assert result["path"] == "secret/delete/meho/v"
    assert result["granted"] == []
    assert result["will_be_denied"] is True


@pytest.mark.asyncio
async def test_preflight_root_token_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A root-class token (capability ``root``) passes regardless of the list."""
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/x": ["root"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.put", {"path": "meho/x"}
    )

    assert result is not None
    assert result["will_be_denied"] is False


@pytest.mark.asyncio
async def test_preflight_explicit_deny_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """An explicit ``deny`` on the path forces ``will_be_denied=True``."""
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/x": ["create", "update", "deny"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.put", {"path": "meho/x"}
    )

    assert result is not None
    assert result["will_be_denied"] is True


@pytest.mark.asyncio
async def test_preflight_fail_soft_when_probe_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A probe fault (Vault unreachable / login error) degrades to no banner.

    Fail-soft mirrors the ``proposed_effect`` builder contract: a missing
    preflight must never block the park.
    """
    fake = install_fake_vault(monkeypatch)
    fake.sys.raise_on_get_capabilities = hvac.exceptions.VaultDown("sealed")

    # Capture the log lines instead of printing them. With no logging set up,
    # structlog prints the failure with every local variable, and those hold
    # made-up secret test data.
    with structlog.testing.capture_logs():
        result = await vault_kv_write_capability_preflight(
            _make_operator(), "vault.kv.put", {"path": "meho/x"}
        )

    assert result is None


# ---------------------------------------------------------------------------
# ``vault.kv.patch`` asks for the rights the patch really uses (#4831, #3897)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "op_id,expected",
    [
        # ``put`` is one unconditional POST: ``create`` for a new secret,
        # ``update`` for an existing one, so both are needed.
        ("vault.kv.put", {"create", "update"}),
        # ``patch`` reads first (``read``) and then writes to a secret that
        # already exists (``update``). It never needs ``create``.
        ("vault.kv.patch", {"read", "update"}),
        ("vault.kv.delete", {"update"}),
        ("vault.kv.metadata.delete", {"delete", "read"}),
    ],
)
def test_write_capabilities_per_op(op_id: str, expected: set[str]) -> None:
    """The per-op capability requirement the preflight checks is pinned per op."""
    assert VAULT_KV_WRITE_CAPABILITIES[op_id] == frozenset(expected)


@pytest.mark.asyncio
async def test_preflight_patch_passes_for_read_update_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``read`` + ``update`` on the data path is enough for a patch (#4831).

    The old requirement asked for ``create`` too, so a role that Vault
    lets patch an existing secret was reported as denied, and since
    #3542 refused before it could park.
    """
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/test/x": ["read", "update"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.patch", {"path": "meho/test/x", "data": {"k": "v"}}
    )

    assert result is not None
    assert result["path"] == "secret/data/meho/test/x"
    assert result["required"] == ["read", "update"]
    assert result["granted"] == ["read", "update"]
    assert result["will_be_denied"] is False


@pytest.mark.asyncio
async def test_preflight_patch_denied_for_write_only_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``create`` + ``update`` without ``read`` is flagged for a patch (#3897).

    hvac's ``patch`` reads the current version before it writes, so a
    write-only role fails at that read. The old requirement let it pass
    and the approval was wasted.
    """
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/test/x": ["create", "update"]}

    result = await vault_kv_write_capability_preflight(
        _make_operator(), "vault.kv.patch", {"path": "meho/test/x", "data": {"k": "v"}}
    )

    assert result is not None
    assert result["required"] == ["read", "update"]
    assert result["will_be_denied"] is True


class _CapabilityAdapter:
    """A stand-in for hvac's HTTP adapter that enforces a Vault ACL.

    Drives the real ``hvac.api.secrets_engines.KvV2`` class so the test
    pins what the installed hvac ``patch`` actually sends: a ``GET`` on the
    data path (``read``) and then a ``POST`` to the existing secret with a
    ``cas`` option (``update``). A missing secret answers ``InvalidPath``
    on the ``GET``, as Vault's 404 does.
    """

    def __init__(self, granted: set[str], *, secret_exists: bool = True) -> None:
        self.granted = granted
        self.secret_exists = secret_exists
        self.posts: list[dict[str, Any]] = []

    def get(self, url: str, **_kwargs: Any) -> dict[str, Any]:
        if "read" not in self.granted:
            raise hvac.exceptions.Forbidden("permission denied")
        if not self.secret_exists:
            raise hvac.exceptions.InvalidPath("no value")
        return {"data": {"data": {"username": "demo"}, "metadata": {"version": 3}}}

    def post(self, url: str, json: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        self.posts.append({"url": url, "json": json})
        needed = "update" if self.secret_exists else "create"
        if needed not in self.granted:
            raise hvac.exceptions.Forbidden("permission denied")
        return {"data": {"version": 4}}


def _install_real_kv_v2(monkeypatch: pytest.MonkeyPatch, adapter: _CapabilityAdapter) -> None:
    from hvac.api.secrets_engines.kv_v2 import KvV2

    fake = install_fake_vault(monkeypatch)
    fake.secrets.kv.v2 = KvV2(adapter=adapter)  # type: ignore[assignment]


@pytest.mark.asyncio
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize(
    "granted",
    [{"read", "update"}, {"create", "read", "update"}],
    ids=["read+update", "create+read+update"],
)
async def test_patch_runs_when_the_preflight_passes(
    monkeypatch: pytest.MonkeyPatch, granted: set[str]
) -> None:
    """A role the preflight passes can run the patch on an existing secret.

    Pins the capability set and the HTTP calls together (#3897): the real
    hvac ``patch`` does a ``GET`` and then one ``POST`` with ``cas`` set
    to the version it read, and ``read`` + ``update`` lets both through.
    """
    from meho_backplane.connectors.vault.ops import vault_kv_patch

    adapter = _CapabilityAdapter(granted)
    _install_real_kv_v2(monkeypatch, adapter)
    assert _capabilities_grant_write(sorted(granted), VAULT_KV_WRITE_CAPABILITIES["vault.kv.patch"])

    result = await vault_kv_patch(
        _make_operator(), None, {"path": "meho/test", "data": {"token": "rotated"}}
    )

    assert result == {"version": 4}
    assert adapter.posts == [
        {
            "url": "/v1/secret/data/meho/test",
            "json": {"options": {"cas": 3}, "data": {"username": "demo", "token": "rotated"}},
        }
    ]


@pytest.mark.asyncio
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize(
    "granted,posts_sent",
    [
        # No ``read``: the first step (the GET) is refused. Nothing is written.
        ({"create", "update"}, 0),
        # No ``update``: the read works, the POST to the existing secret is refused.
        ({"read"}, 1),
        ({"create", "read"}, 1),
    ],
    ids=["create+update", "read", "create+read"],
)
async def test_patch_fails_when_the_preflight_denies(
    monkeypatch: pytest.MonkeyPatch, granted: set[str], posts_sent: int
) -> None:
    """A role the preflight denies fails the same way at execution (#3897)."""
    from meho_backplane.connectors.vault.ops import vault_kv_patch

    adapter = _CapabilityAdapter(granted)
    _install_real_kv_v2(monkeypatch, adapter)
    assert not _capabilities_grant_write(
        sorted(granted), VAULT_KV_WRITE_CAPABILITIES["vault.kv.patch"]
    )

    with pytest.raises(hvac.exceptions.Forbidden):
        await vault_kv_patch(
            _make_operator(), None, {"path": "meho/test", "data": {"token": "rotated"}}
        )

    assert len(adapter.posts) == posts_sent


@pytest.mark.asyncio
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_patch_never_writes_a_missing_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    """A patch on a missing secret stops at the read; ``create`` is never used."""
    from meho_backplane.connectors.vault.ops import vault_kv_patch

    adapter = _CapabilityAdapter({"create", "read", "update"}, secret_exists=False)
    _install_real_kv_v2(monkeypatch, adapter)

    with pytest.raises(hvac.exceptions.InvalidPath):
        await vault_kv_patch(
            _make_operator(), None, {"path": "meho/test", "data": {"token": "rotated"}}
        )

    assert adapter.posts == []


class _NestedSecretAdapter(_CapabilityAdapter):
    """The stored secret holds an object value with two keys inside it."""

    def get(self, url: str, **_kwargs: Any) -> dict[str, Any]:
        return {
            "data": {
                "data": {"creds": {"user": "demo", "port": "5432"}, "note": "kept"},
                "metadata": {"version": 3},
            }
        }


@pytest.mark.asyncio
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_patch_with_an_object_value_removes_the_keys_it_does_not_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only top-level keys are merged, so ``vault.kv.patch`` can delete.

    hvac's own ``patch`` reads the stored secret, merges the sent keys
    into it one level deep, and writes the result. An object value
    replaces the whole stored object, so ``port`` inside ``creds`` is
    gone after the call. This is why the op declares ``deletes``.
    """
    from meho_backplane.connectors.vault.ops import vault_kv_patch

    adapter = _NestedSecretAdapter({"read", "update"})
    _install_real_kv_v2(monkeypatch, adapter)

    result = await vault_kv_patch(
        _make_operator(), None, {"path": "meho/test", "data": {"creds": {"user": "rotated"}}}
    )

    assert result == {"version": 4}
    (post,) = adapter.posts
    assert post["json"]["data"] == {"creds": {"user": "rotated"}, "note": "kept"}
