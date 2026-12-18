# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The dispatcher removes a target's own login secret from every answer and error.

A connector reads the target's login from the secret store
(:func:`~meho_backplane.connectors._shared.vault_creds.load_basic_credentials`).
When the system repeats the password, or the Basic login text made from it,
the caller, the audit row and the error text never hold it.
"""

from __future__ import annotations

import base64
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors._shared.vault_creds import load_basic_credentials
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import dispatch, register_typed_operation, reset_dispatcher_caches
from meho_backplane.redaction.active_secrets import ACTIVE_SECRET_MARK
from meho_backplane.settings import get_settings

from ._vault_fakes import install_fake_client

# Made up for this test; no real login uses it.
_PASSWORD = "Made-Up-Pass-7731"
_USERNAME = "svc-made-up"
_BASIC = base64.b64encode(f"{_USERNAME}:{_PASSWORD}".encode()).decode()
_TENANT_A = UUID("00000000-0000-0000-0000-00000000a0a0")
_TENANT_B = UUID("00000000-0000-0000-0000-00000000b0b0")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset() -> Iterator[None]:
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture
def embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


class _Fingerprint:
    version: str | None = None


class _Target:
    def __init__(self, tenant_id: UUID, target_id: UUID | None = None) -> None:
        self.product = "vault"
        self.fingerprint = _Fingerprint()
        self.preferred_impl_id: str | None = None
        self.id = target_id or uuid.uuid4()
        self.tenant_id = tenant_id
        self.name = "lab-system"
        self.host = "lab-system.example.test"
        self.port = 443
        self.auth_model = "shared_service_account"
        self.secret_ref = f"tenants/{tenant_id}/lab-system"


class _StubConnector(Connector):
    product = "vault"
    version = "1.x"
    impl_id = "vault"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


def _operator(tenant_id: UUID = _TENANT_A) -> Operator:
    return Operator(
        sub="op-test",
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


async def _echo_login(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """A system that quotes the login back: the password and the Basic header."""
    if params.get("login", True):
        await load_basic_credentials(target, operator)
    return {
        "debug": f"sent Authorization: Basic {_BASIC}",
        "config": {"password_hint": f"was {_PASSWORD}", "url": f"https://u:{_PASSWORD}@host/x"},
        "items": [_PASSWORD, "kept"],
        "user": _USERNAME,
    }


async def _fail_with_login(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    await load_basic_credentials(target, operator)
    raise RuntimeError(f"login refused for {_USERNAME} with password {_PASSWORD}")


async def _result_with_login(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """A handler that builds its own result, with the password in a key, a value and extras."""
    credentials = await load_basic_credentials(target, operator)
    password = credentials["password"].strip()
    return OperationResult(
        op_id="vault.result.read",
        status=params.get("status", "ok"),
        result={f"https://u:{password}@host/x": {"seen": f"sent {password}"}},
        extras={"note": f"Basic {base64.b64encode(f'{_USERNAME}:{password}'.encode()).decode()}"},
        duration_ms=1.0,
    )


async def _register(embedding_service: AsyncMock) -> None:
    register_connector_v2(product="vault", version="", impl_id="", cls=_StubConnector)
    for op_id, handler in (
        ("vault.echo.read", _echo_login),
        ("vault.fail.read", _fail_with_login),
        ("vault.result.read", _result_with_login),
    ):
        await register_typed_operation(
            product="vault",
            version="1.x",
            impl_id="vault",
            op_id=op_id,
            handler=handler,
            summary="Made-up read for this test.",
            description="Read.",
            parameter_schema={
                "type": "object",
                "properties": {"login": {"type": "boolean"}, "status": {"type": "string"}},
            },
            safety_level="safe",
            when_to_use=None,
            embedding_service=embedding_service,
            changes_rights=False,
        )


async def _audit_rows(op_id: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list(
            (await session.execute(select(AuditLog).where(AuditLog.path == op_id))).scalars().all()
        )


@pytest.mark.asyncio
async def test_a_repeated_password_and_basic_login_never_reach_the_caller_or_the_audit_row(
    monkeypatch: pytest.MonkeyPatch, embedding_service: AsyncMock
) -> None:
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})
    await _register(embedding_service)

    result = await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.echo.read",
        target=_Target(_TENANT_A),
        params={},
    )

    assert result.status == "ok", result.error
    shown = str(result.result)
    assert _PASSWORD not in shown
    assert _BASIC not in shown
    assert ACTIVE_SECRET_MARK in shown
    assert result.result is not None
    assert result.result["items"] == [ACTIVE_SECRET_MARK, "kept"]
    # The user name is no secret: it stays.
    assert result.result["user"] == _USERNAME
    rows = await _audit_rows("vault.echo.read")
    assert len(rows) == 1
    stored = str(rows[0].raw_payload) + str(rows[0].payload)
    assert _PASSWORD not in stored
    assert _BASIC not in stored


@pytest.mark.asyncio
async def test_a_call_on_a_kept_login_is_scrubbed_too(
    monkeypatch: pytest.MonkeyPatch, embedding_service: AsyncMock
) -> None:
    """The second call reads no secret (a cached login) and is still scrubbed."""
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})
    await _register(embedding_service)
    target = _Target(_TENANT_A)
    for login in (True, False):
        result = await dispatch(
            operator=_operator(),
            connector_id="vault-1.x",
            op_id="vault.echo.read",
            target=target,
            params={"login": login},
        )
        assert result.status == "ok", result.error
        assert _PASSWORD not in str(result.result)
        assert _BASIC not in str(result.result)


@pytest.mark.asyncio
async def test_a_password_in_a_connector_error_is_scrubbed(
    monkeypatch: pytest.MonkeyPatch, embedding_service: AsyncMock
) -> None:
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})
    await _register(embedding_service)

    result = await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.fail.read",
        target=_Target(_TENANT_A),
        params={},
    )

    assert result.status == "error"
    whole = result.model_dump_json()
    assert _PASSWORD not in whole
    rows = await _audit_rows("vault.fail.read")
    assert len(rows) == 1
    assert _PASSWORD not in str(rows[0].payload)


@pytest.mark.asyncio
async def test_a_secret_of_tenant_a_is_not_used_on_a_target_of_tenant_b(
    monkeypatch: pytest.MonkeyPatch, embedding_service: AsyncMock
) -> None:
    """Same target id in tenant B: its answer is not scrubbed with tenant A's values.

    A scrub with another tenant's values would tell tenant B that its text
    holds tenant A's password.
    """
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": _PASSWORD})
    await _register(embedding_service)
    shared_id = uuid.uuid4()
    await dispatch(
        operator=_operator(_TENANT_A),
        connector_id="vault-1.x",
        op_id="vault.echo.read",
        target=_Target(_TENANT_A, shared_id),
        params={},
    )

    result = await dispatch(
        operator=_operator(_TENANT_B),
        connector_id="vault-1.x",
        op_id="vault.echo.read",
        target=_Target(_TENANT_B, shared_id),
        params={"login": False},
    )

    assert result.status == "ok", result.error
    assert result.result is not None
    assert result.result["items"] == [_PASSWORD, "kept"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["ok", "denied"])
async def test_a_result_the_handler_builds_itself_is_scrubbed(
    monkeypatch: pytest.MonkeyPatch, embedding_service: AsyncMock, status: str
) -> None:
    """The store value ends with a line end; the handler cuts it off and repeats the rest.

    A ``denied`` result also writes an audit row with the result's extras.
    """
    install_fake_client(monkeypatch, secret={"username": _USERNAME, "password": f"{_PASSWORD}\n"})
    await _register(embedding_service)

    result = await dispatch(
        operator=_operator(),
        connector_id="vault-1.x",
        op_id="vault.result.read",
        target=_Target(_TENANT_A),
        params={"status": status},
    )

    assert result.status == status, result.error
    whole = result.model_dump_json()
    assert _PASSWORD not in whole
    assert _BASIC not in whole
    assert result.result == {
        f"https://u:{ACTIVE_SECRET_MARK}@host/x": {"seen": f"sent {ACTIVE_SECRET_MARK}"}
    }
    for row in await _audit_rows("vault.result.read"):
        stored = str(row.raw_payload) + str(row.payload)
        assert _PASSWORD not in stored
        assert _BASIC not in stored
    if status == "denied":
        assert len(await _audit_rows("vault.result.read")) == 1
