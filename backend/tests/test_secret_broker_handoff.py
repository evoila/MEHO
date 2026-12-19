# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for moving a secret to another MEHO instance in two approved steps.

``secret.handoff.export`` runs on instance A: it reads a value and puts it
into a one-time Vault handoff (response wrapping) on A's store.
``secret.handoff.import`` runs on instance B: it uses the handoff once at
A's store and writes the value into B's store.

Each test uses in-process fake stores (:class:`_FakeStore`), no real Vault.
A fake store keeps KV-v2 fields and handoffs; a handoff works once. Two
separate fake stores stand for the two instances' stores. "This instance's
store" is whichever fake the ``auth.vault._build_client`` seam returns at
the moment; the other instance's store is reached over HTTP through the
``handoff._build_store_client`` seam: a mock transport routes each request
to a fake store by URL, so the real request, header and status handling
runs.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

import httpx
import hvac.exceptions
import pytest
import requests.exceptions
import structlog
from cryptography.fernet import Fernet
from fastapi import Request, Response
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.agent import approval_wait
from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.api.v1.approvals import DecideRequestBody, decide_approval_request
from meho_backplane.api.v1.operations import _run_approved_call, post_call
from meho_backplane.auth import vault as vault_module
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.broadcast.events import classify_op
from meho_backplane.connectors._shared.pinned_transport import _PinnedAsyncBackend
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.secret import handoff as handoff_module
from meho_backplane.connectors.secret.handoff import (
    SecretHandoffDestinationBlockedError,
    SecretHandoffDigestMismatchError,
    SecretHandoffInvalidError,
    SecretHandoffRefusedError,
    SecretHandoffSinkWriteError,
    SecretHandoffStoreError,
    SecretHandoffUnreachableError,
    secret_handoff_export,
    secret_handoff_import,
)
from meho_backplane.connectors.secret.handoff_ops import register_secret_handoff_operations
from meho_backplane.connectors.secret.handoff_preview import (
    build_secret_handoff_export_preview,
    build_secret_handoff_import_preview,
)
from meho_backplane.connectors.vault.tenant_scope import VaultTenantScopeError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, OperationRun
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools._call_operation_run_approved import _PROPERTY
from meho_backplane.mcp.tools.operations import _call_operation_handler
from meho_backplane.operations import approval_queue, dispatch, reset_dispatcher_caches
from meho_backplane.operations._preview import PreviewContext
from meho_backplane.operations._secret_values import (
    CALLER_ONLY_VALUE_MARK,
    without_caller_only_fields,
)
from meho_backplane.operations._validate import compute_value_fingerprint
from meho_backplane.operations._vendor_text import VENDOR_TEXT_WITHHELD
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approved_reveal import (
    WAITING_FOR_REQUESTER,
    RevealFetchRefusedError,
    fetch_approved_reveal,
    run_once_for_requester,
    waits_for_requester,
)
from meho_backplane.operations.delivery_budget import measure_delivered_wire_bytes
from meho_backplane.operations.meta_tools import CallOperationBody
from meho_backplane.operations.operation_run_service import OperationRunService
from meho_backplane.operations.requester_run_text import HOSTED_WAIT_ENDED_STEP
from meho_backplane.operations.reveal_console_only import reveal_refusal_text
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.ssrf_guard import TARGET_SSRF_ALLOWLIST_ENV
from tests.mcp_test_fixtures import post_mcp

#: The moved value. Generated so no literal secret sits in the source.
_VALUE = f"handoff-value-{secrets.token_hex(6)}"
_VALUE_SHA256 = hashlib.sha256(_VALUE.encode()).hexdigest()


def _handoff_fingerprint(store: _FakeStore, token: str) -> str:
    """The fingerprint both steps answer: HMAC of the value under the key in the handoff."""
    check_key = bytes.fromhex(store.handoffs[token]["check_key"])
    return hmac.new(check_key, _VALUE.encode(), hashlib.sha256).hexdigest()


_TENANT_A = UUID("aaaaaaaa-0000-0000-0000-00000000000a")
_TENANT_B = UUID("bbbbbbbb-0000-0000-0000-00000000000b")

_STORE_A_HOST = "store-a.test.invalid"
_STORE_A_URL = f"https://{_STORE_A_HOST}:8200"
_STORE_TARGET = "instance-a-vault"

_SOURCE_PATH = f"tenants/{_TENANT_A}/targets/db"
_SINK_PATH = f"tenants/{_TENANT_B}/targets/db"
_FROM = f"vault:{_SOURCE_PATH}#password"
_TO = f"vault:{_SINK_PATH}#password"


# ---------------------------------------------------------------------------
# Fake stores
# ---------------------------------------------------------------------------


class _FakeStore:
    """One Vault-API store: KV-v2 fields plus one-time handoffs."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.kv: dict[str, dict[str, str]] = {}
        self.handoffs: dict[str, dict[str, Any]] = {}
        self.login_exc: Exception | None = None
        self.wrap_exc: Exception | None = None
        #: When set, every unwrap answers this HTTP status instead of working.
        self.unwrap_status: int | None = None
        self.unwrap_calls = 0
        self.writes: list[tuple[str, dict[str, str]]] = []

    def client(self, token: str | None = None) -> _FakeStoreClient:
        return _FakeStoreClient(self, token)

    def handle(self, request: httpx.Request) -> httpx.Response:
        """Answer one HTTP request the way Vault's unwrap endpoint does."""
        if request.method != "POST" or request.url.path != "/v1/sys/wrapping/unwrap":
            return httpx.Response(404, json={"errors": []})
        self.unwrap_calls += 1
        if self.unwrap_status is not None:
            headers = {"location": "https://elsewhere.test.invalid/v1/sys/wrapping/unwrap"}
            return httpx.Response(self.unwrap_status, headers=headers, json={"errors": []})
        payload = self.handoffs.pop(request.headers.get("X-Vault-Token", ""), None)
        if payload is None:
            return httpx.Response(
                400, json={"errors": ["wrapping token is not valid or does not exist"]}
            )
        return httpx.Response(200, json={"data": payload})


class _NS:
    """A tiny attribute bag for hvac's nested client namespaces."""


class _FakeStoreClient:
    """The slice of ``hvac.Client`` the broker and the handoff steps call."""

    def __init__(self, store: _FakeStore, token: str | None) -> None:
        self.store = store
        self.token = token
        self.auth = _NS()
        self.auth.jwt = _NS()
        self.auth.jwt.jwt_login = self._jwt_login
        self.auth.token = _NS()
        self.auth.token.revoke_self = lambda: None
        self.secrets = _NS()
        self.secrets.kv = _NS()
        self.secrets.kv.v2 = _NS()
        self.secrets.kv.v2.read_secret_version = self._read
        self.secrets.kv.v2.create_or_update_secret = self._write
        self.sys = _NS()
        self.sys.wrap = self._wrap

    def _jwt_login(self, role: str, jwt: str, path: str | None = None) -> dict[str, Any]:
        del role, jwt, path
        if self.store.login_exc is not None:
            raise self.store.login_exc
        self.token = f"login-{secrets.token_hex(4)}"
        return {"auth": {"client_token": self.token}}

    def _read(self, path: str, mount_point: str, raise_on_deleted_version: bool) -> dict[str, Any]:
        del mount_point, raise_on_deleted_version
        return {"data": {"data": dict(self.store.kv.get(path, {}))}}

    def _write(self, path: str, secret: dict[str, str], cas: Any, mount_point: str) -> None:
        del cas, mount_point
        self.store.kv[path] = dict(secret)
        self.store.writes.append((path, dict(secret)))

    def _wrap(self, payload: dict[str, Any], ttl: int) -> dict[str, Any]:
        if self.store.wrap_exc is not None:
            raise self.store.wrap_exc
        token = f"wrap-{secrets.token_hex(8)}"
        self.store.handoffs[token] = dict(payload)
        return {"wrap_info": {"token": token, "ttl": ttl, "creation_path": "sys/wrapping/wrap"}}


class _Instances:
    """Two instances' stores, and a switch for which one is 'this instance'."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.store_a = _FakeStore("a")
        self.store_b = _FakeStore("b")
        self.local = self.store_a
        self.remote_by_url: dict[str, _FakeStore] = {_STORE_A_URL: self.store_a}
        self.remote_calls: list[dict[str, Any]] = []
        self.remote_requests: list[httpx.Request] = []

        def _build_local(_settings: Any, *, token: str | None = None) -> _FakeStoreClient:
            return self.local.client(token)

        def _handle(request: httpx.Request) -> httpx.Response:
            self.remote_requests.append(request)
            store = self.remote_by_url.get(f"{request.url.scheme}://{request.url.netloc.decode()}")
            if store is None:
                raise httpx.ConnectError("name or service not known", request=request)
            return store.handle(request)

        def _build_remote(store: handoff_module._RemoteStore) -> httpx.AsyncClient:
            self.remote_calls.append({"url": store.url, "verify": store.verify})
            return httpx.AsyncClient(
                base_url=store.url, transport=httpx.MockTransport(_handle), follow_redirects=False
            )

        monkeypatch.setattr(vault_module, "_build_client", _build_local)
        monkeypatch.setattr(handoff_module, "_build_store_client", _build_remote)

    def on_a(self) -> None:
        self.local = self.store_a

    def on_b(self) -> None:
        self.local = self.store_b


# ---------------------------------------------------------------------------
# Fixtures + helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.setenv("VAULT_KV_TENANT_SCOPE_PREFIX", "secret/tenants/{tenant_id}/")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    reset_dispatcher_caches()


@pytest.fixture
def instances(monkeypatch: pytest.MonkeyPatch) -> _Instances:
    pair = _Instances(monkeypatch)
    pair.store_a.kv[_SOURCE_PATH] = {"password": _VALUE, "username": "svc"}
    return pair


@pytest.fixture
async def _registered_ops() -> AsyncIterator[None]:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_secret_handoff_operations(embedding_service=service)
    yield


@pytest.fixture
async def store_target() -> None:
    """On instance B: a target whose host is instance A's store."""
    await _seed_target(_STORE_TARGET, product="vault")


async def _seed_target(name: str, *, product: str, host: str = _STORE_A_HOST) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            TargetORM(
                tenant_id=_TENANT_B,
                name=name,
                aliases=[],
                product=product,
                host=host,
                port=8200,
                fqdn=None,
                secret_ref=None,
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                notes="seeded by test_secret_broker_handoff",
            )
        )
        await session.commit()


def _operator(tenant_id: UUID) -> Operator:
    return Operator(
        sub=f"operator-{tenant_id.hex[:4]}",
        name=None,
        email=None,
        raw_jwt="fake.jwt.value",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )


def _import_params(token: str, **extra: Any) -> dict[str, Any]:
    return {"handoff_token": token, "store": _STORE_TARGET, "to": _TO, **extra}


async def _export_on_a(instances: _Instances) -> dict[str, Any]:
    instances.on_a()
    return await secret_handoff_export(_operator(_TENANT_A), None, {"from": _FROM})


async def _dispatch(
    tenant_id: UUID,
    op_id: str,
    params: dict[str, Any],
    *,
    approved: bool = True,
    web_session: bool = False,
) -> OperationResult:
    return await dispatch(
        operator=_operator(tenant_id).model_copy(update={"web_session": web_session}),
        connector_id="secret-broker-1.x",
        op_id=op_id,
        target=None,
        params=params,
        _approved=approved,
        console_value_page=web_session,
    )


def _in_console(operator: Operator) -> Operator:
    """*operator* signed in to the web console, as on the console's value page."""
    return operator.model_copy(update={"web_session": True})


async def _audit_rows(op_id: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        result = await session.execute(select(AuditLog).where(AuditLog.path == op_id))
        return list(result.scalars().all())


# ---------------------------------------------------------------------------
# Registration + classification
# ---------------------------------------------------------------------------


async def test_both_steps_are_dangerous_and_need_approval(_registered_ops: None) -> None:
    async with get_sessionmaker()() as session:
        rows = (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.impl_id == "secret-broker",
                    EndpointDescriptor.op_id.in_(
                        ["secret.handoff.export", "secret.handoff.import"]
                    ),
                )
            )
        ).scalars()
        by_op = {row.op_id: row for row in rows}
    assert set(by_op) == {"secret.handoff.export", "secret.handoff.import"}
    for row in by_op.values():
        assert row.safety_level == "dangerous"
        assert row.requires_approval is True


def test_steps_are_pinned_as_credential_classes() -> None:
    # Export returns the handoff; import carries it in params.
    assert classify_op("secret.handoff.export") == "credential_mint"
    assert classify_op("secret.handoff.import") == "credential_write"


# ---------------------------------------------------------------------------
# Export on A
# ---------------------------------------------------------------------------


async def test_export_returns_handoff_fingerprint_and_length_never_the_value(
    instances: _Instances,
) -> None:
    with structlog.testing.capture_logs() as logs:
        result = await _export_on_a(instances)

    assert result["status"] == "exported"
    assert result["length"] == len(_VALUE.encode())
    assert result["handoff_ttl_seconds"] == 3600
    # The handoff is a reference into store A, not the value. It carries the
    # value and the random key the fingerprint is computed under.
    handoff = instances.store_a.handoffs[result["handoff_token"]]
    assert handoff == {"value": _VALUE, "check_key": handoff["check_key"]}
    assert len(bytes.fromhex(handoff["check_key"])) == 32
    assert result["value_fingerprint"] == _handoff_fingerprint(
        instances.store_a, result["handoff_token"]
    )
    # Not the plain hash of the value, in the answer or in the audit row.
    assert result["value_fingerprint"] != _VALUE_SHA256
    assert _VALUE_SHA256 not in json.dumps(result)
    assert _VALUE not in json.dumps(result)
    assert _VALUE not in repr(logs)


async def test_two_exports_of_the_same_value_give_different_fingerprints(
    instances: _Instances,
) -> None:
    first = await _export_on_a(instances)
    second = await _export_on_a(instances)
    assert first["value_fingerprint"] != second["value_fingerprint"]


async def test_export_keeps_the_source_tenant_guard(instances: _Instances) -> None:
    instances.on_a()
    foreign = f"vault:tenants/{_TENANT_B}/targets/db#password"
    with pytest.raises(SecretHandoffRefusedError) as excinfo:
        await secret_handoff_export(_operator(_TENANT_A), None, {"from": foreign})
    assert isinstance(excinfo.value.__cause__, VaultTenantScopeError)
    message = str(excinfo.value)
    assert foreign in message
    assert "tenant path" in message
    assert "secret.handoff.export again" in message
    assert instances.store_a.handoffs == {}


async def test_export_missing_field_names_source_and_next_step(instances: _Instances) -> None:
    """The source path exists but has no such field: a plain error, no handoff."""
    instances.on_a()
    missing = f"vault:{_SOURCE_PATH}#api_key"
    with pytest.raises(SecretHandoffStoreError) as excinfo:
        await secret_handoff_export(_operator(_TENANT_A), None, {"from": missing})
    message = str(excinfo.value)
    assert missing in message
    assert "VaultSecretRefError" in message
    assert "secret.handoff.export again" in message
    assert _VALUE not in message
    assert instances.store_a.handoffs == {}


async def test_export_refused_wrap_names_store_and_path(instances: _Instances) -> None:
    """The store refuses the wrap call (no right on the path): a plain error."""
    instances.on_a()
    instances.store_a.wrap_exc = hvac.exceptions.Forbidden("permission denied")
    with pytest.raises(SecretHandoffRefusedError) as excinfo:
        await secret_handoff_export(_operator(_TENANT_A), None, {"from": _FROM})
    message = str(excinfo.value)
    assert "sys/wrapping/wrap" in message
    assert "this instance's secret store" in message
    assert _VALUE not in message


async def test_export_refused_jwt_login_maps_to_refused(
    instances: _Instances, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused Vault login on the wrap step is a plain 'refused' error."""
    instances.on_a()
    calls = {"n": 0}
    original = instances.store_a.client

    def _second_login_refused(token: str | None = None) -> _FakeStoreClient:
        calls["n"] += 1
        client = original(token)
        if calls["n"] == 2:
            instances.store_a.login_exc = hvac.exceptions.Forbidden("role denied")
        return client

    monkeypatch.setattr(instances.store_a, "client", _second_login_refused)
    with pytest.raises(SecretHandoffRefusedError) as excinfo:
        await secret_handoff_export(_operator(_TENANT_A), None, {"from": _FROM})
    assert "sys/wrapping/wrap" in str(excinfo.value)
    assert instances.store_a.handoffs == {}


# ---------------------------------------------------------------------------
# Import on B
# ---------------------------------------------------------------------------


async def test_import_writes_value_into_the_other_store(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()

    with structlog.testing.capture_logs() as logs, bound_target_view(WHOLE_TENANT):
        result = await secret_handoff_import(
            _operator(_TENANT_B),
            None,
            _import_params(
                exported["handoff_token"], expect_fingerprint=exported["value_fingerprint"]
            ),
        )

    assert result == {
        "status": "imported",
        "value_fingerprint": exported["value_fingerprint"],
        "length": len(_VALUE.encode()),
    }
    assert instances.store_b.kv[_SINK_PATH] == {"password": _VALUE}
    # Store A was only unwrapped, never written by the import.
    assert instances.store_a.writes == []
    assert instances.remote_calls == [{"url": _STORE_A_URL, "verify": True}]
    assert _VALUE not in repr(logs)


async def test_import_handoff_used_twice_fails_plainly(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    params = _import_params(exported["handoff_token"])
    with bound_target_view(WHOLE_TENANT):
        await secret_handoff_import(_operator(_TENANT_B), None, params)

    with pytest.raises(SecretHandoffInvalidError) as excinfo, bound_target_view(WHOLE_TENANT):
        await secret_handoff_import(_operator(_TENANT_B), None, params)

    message = str(excinfo.value)
    assert _STORE_TARGET in message
    assert "sys/wrapping/unwrap" in message
    assert "already used" in message
    assert _VALUE not in message
    assert exported["handoff_token"] not in message
    assert len(instances.store_b.writes) == 1


async def test_import_wrong_address_fails_plainly(
    instances: _Instances,
) -> None:
    exported = await _export_on_a(instances)
    await _seed_target(_STORE_TARGET, product="vault", host="wrong-host.test.invalid")
    instances.on_b()

    with pytest.raises(SecretHandoffUnreachableError) as excinfo, bound_target_view(WHOLE_TENANT):
        await secret_handoff_import(
            _operator(_TENANT_B), None, _import_params(exported["handoff_token"])
        )

    message = str(excinfo.value)
    assert "wrong-host.test.invalid" in message
    assert _STORE_TARGET in message
    assert "sys/wrapping/unwrap" in message
    assert _VALUE not in message
    assert instances.store_b.writes == []


async def test_import_refused_by_the_other_store_fails_plainly(
    instances: _Instances, store_target: None
) -> None:
    """A store that answers 403 (token unknown there) gives the same plain error."""
    instances.on_b()
    instances.store_a.unwrap_status = 403

    with pytest.raises(SecretHandoffInvalidError) as excinfo, bound_target_view(WHOLE_TENANT):
        await secret_handoff_import(_operator(_TENANT_B), None, _import_params("not-a-handoff"))
    assert "sys/wrapping/unwrap" in str(excinfo.value)
    assert instances.store_b.writes == []


async def test_import_refused_sink_login_says_handoff_is_used(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    instances.store_b.login_exc = hvac.exceptions.Forbidden("role denied")

    with pytest.raises(SecretHandoffSinkWriteError) as excinfo, bound_target_view(WHOLE_TENANT):
        await secret_handoff_import(
            _operator(_TENANT_B), None, _import_params(exported["handoff_token"])
        )

    message = str(excinfo.value)
    assert f"vault:{_SINK_PATH}#password" in message
    assert "make a new handoff" in message
    assert "role denied" not in message
    assert _VALUE not in message


async def test_import_checks_sink_tenant_before_using_the_handoff(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    foreign_sink = f"vault:tenants/{_TENANT_A}/targets/db#password"

    with pytest.raises(SecretHandoffRefusedError) as excinfo:
        await secret_handoff_import(
            _operator(_TENANT_B),
            None,
            {
                "handoff_token": exported["handoff_token"],
                "store": _STORE_TARGET,
                "to": foreign_sink,
            },
        )
    assert isinstance(excinfo.value.__cause__, VaultTenantScopeError)
    message = str(excinfo.value)
    assert foreign_sink in message
    assert "still usable" in message
    assert exported["handoff_token"] not in message

    # The handoff was not used, so a corrected import still works.
    assert instances.store_a.unwrap_calls == 0
    assert exported["handoff_token"] in instances.store_a.handoffs


async def test_import_digest_mismatch_writes_nothing(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()

    with (
        pytest.raises(SecretHandoffDigestMismatchError) as excinfo,
        bound_target_view(WHOLE_TENANT),
    ):
        await secret_handoff_import(
            _operator(_TENANT_B),
            None,
            _import_params(exported["handoff_token"], expect_fingerprint="f" * 64),
        )

    assert _VALUE not in str(excinfo.value)
    assert instances.store_b.writes == []
    assert instances.store_a.handoffs == {}


async def test_import_checks_the_fingerprint_without_case(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()

    with bound_target_view(WHOLE_TENANT):
        result = await secret_handoff_import(
            _operator(_TENANT_B),
            None,
            _import_params(
                exported["handoff_token"], expect_fingerprint=exported["value_fingerprint"].upper()
            ),
        )

    assert result["value_fingerprint"] == exported["value_fingerprint"]
    assert instances.store_b.kv[_SINK_PATH] == {"password": _VALUE}


async def test_import_of_a_handoff_without_key_refuses_the_fingerprint_check(
    instances: _Instances, store_target: None
) -> None:
    """A handoff made by an older MEHO has no key, so expect_fingerprint cannot be checked."""
    token = f"wrap-{secrets.token_hex(8)}"
    instances.store_a.handoffs[token] = {"value": _VALUE}
    instances.on_b()

    with (
        pytest.raises(SecretHandoffDigestMismatchError, match="older MEHO version") as excinfo,
        bound_target_view(WHOLE_TENANT),
    ):
        await secret_handoff_import(
            _operator(_TENANT_B), None, _import_params(token, expect_fingerprint="f" * 64)
        )

    assert _VALUE not in str(excinfo.value)
    assert "leave expect_fingerprint out" in str(excinfo.value)
    assert instances.store_b.writes == []
    assert instances.store_a.handoffs == {}


async def test_import_of_a_handoff_without_key_answers_this_installs_fingerprint(
    instances: _Instances, store_target: None
) -> None:
    token = f"wrap-{secrets.token_hex(8)}"
    instances.store_a.handoffs[token] = {"value": _VALUE}
    instances.on_b()

    with bound_target_view(WHOLE_TENANT):
        result = await secret_handoff_import(_operator(_TENANT_B), None, _import_params(token))

    assert result == {
        "status": "imported",
        "value_fingerprint": compute_value_fingerprint(_VALUE.encode()),
        "length": len(_VALUE.encode()),
    }
    assert result["value_fingerprint"] != _VALUE_SHA256
    assert instances.store_b.kv[_SINK_PATH] == {"password": _VALUE}


@pytest.mark.parametrize("check_key", ["not-hex", 7, "ab" * 16])
async def test_import_refuses_a_handoff_with_a_broken_key(
    instances: _Instances, store_target: None, check_key: Any
) -> None:
    token = f"wrap-{secrets.token_hex(8)}"
    instances.store_a.handoffs[token] = {"value": _VALUE, "check_key": check_key}
    instances.on_b()

    with (
        pytest.raises(SecretHandoffStoreError, match="check_key") as excinfo,
        bound_target_view(WHOLE_TENANT),
    ):
        await secret_handoff_import(_operator(_TENANT_B), None, _import_params(token))

    assert _VALUE not in str(excinfo.value)
    assert instances.store_b.writes == []


async def test_import_writes_only_to_a_vault_place(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    linux_sink = "linux:seat-host/home/agent/.config/meho/key#agent"
    run_remote = AsyncMock()

    with (
        patch(
            "meho_backplane.connectors.linux.secret_endpoint.run_remote_bash_with_sudo",
            run_remote,
        ),
        pytest.raises(SecretHandoffRefusedError, match="only to a 'vault:' place") as excinfo,
    ):
        await secret_handoff_import(
            _operator(_TENANT_B),
            None,
            {
                "handoff_token": exported["handoff_token"],
                "store": _STORE_TARGET,
                "to": linux_sink,
            },
        )
    assert "still usable" in str(excinfo.value)
    assert exported["handoff_token"] not in str(excinfo.value)
    # The handoff was not used, and no SSH ran.
    assert instances.store_a.unwrap_calls == 0
    assert instances.remote_calls == []
    assert exported["handoff_token"] in instances.store_a.handoffs
    run_remote.assert_not_awaited()


async def test_import_refuses_a_store_target_that_is_not_vault(instances: _Instances) -> None:
    exported = await _export_on_a(instances)
    await _seed_target(_STORE_TARGET, product="linux")
    instances.on_b()

    with (
        pytest.raises(SecretHandoffStoreError, match="product 'linux'"),
        bound_target_view(WHOLE_TENANT),
    ):
        await secret_handoff_import(
            _operator(_TENANT_B), None, _import_params(exported["handoff_token"])
        )
    assert instances.remote_calls == []


# ---------------------------------------------------------------------------
# The other store's address: screened, pinned, no redirects
# ---------------------------------------------------------------------------


def _resolve_to(monkeypatch: pytest.MonkeyPatch, *ips: str) -> None:
    """Point the destination guard's DNS seam at a fixed answer (no real DNS)."""
    import ipaddress

    addrs = [ipaddress.ip_address(ip) for ip in ips]
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda host: addrs)


async def test_store_client_pins_the_screened_address_and_follows_no_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real client dials only an address the guard passed, and never follows a redirect."""
    monkeypatch.delenv(TARGET_SSRF_ALLOWLIST_ENV, raising=False)
    store = handoff_module._RemoteStore(
        label=f"store target {_STORE_TARGET!r}", host=_STORE_A_HOST, url=_STORE_A_URL, verify=True
    )
    client = handoff_module._build_store_client(store)
    try:
        assert client.follow_redirects is False
        backend = client._transport._pool._network_backend  # type: ignore[attr-defined]
        assert isinstance(backend, _PinnedAsyncBackend)

        _resolve_to(monkeypatch, "93.184.216.34")
        assert backend._resolver(_STORE_A_HOST) == ["93.184.216.34"]

        # The resolver flips to a private address when the socket opens.
        _resolve_to(monkeypatch, "10.0.0.5")
        with pytest.raises(SecretHandoffDestinationBlockedError) as excinfo:
            backend._resolver(_STORE_A_HOST)
        assert "10.0.0.5" not in str(excinfo.value)
    finally:
        await client.aclose()


async def test_import_refuses_a_store_whose_address_is_now_blocked(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After registration the store's name resolves to a private address: nothing is sent."""
    exported = await _export_on_a(instances)
    instances.on_b()
    monkeypatch.delenv(TARGET_SSRF_ALLOWLIST_ENV, raising=False)
    _resolve_to(monkeypatch, "10.0.0.5")

    result = await _dispatch(
        _TENANT_B, "secret.handoff.import", _import_params(exported["handoff_token"])
    )

    assert result.status == "error"
    assert result.error == "connector_error: SecretHandoffDestinationBlockedError"
    remediation = result.extras["remediation"]
    assert _STORE_TARGET in remediation
    assert TARGET_SSRF_ALLOWLIST_ENV in remediation
    assert "still usable" in remediation
    assert "10.0.0.5" not in remediation
    assert instances.remote_requests == []
    assert exported["handoff_token"] in instances.store_a.handoffs
    assert instances.store_b.writes == []
    assert exported["handoff_token"] not in result.model_dump_json()


async def test_import_does_not_follow_a_redirect(instances: _Instances, store_target: None) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    instances.store_a.unwrap_status = 302

    with pytest.raises(SecretHandoffStoreError) as excinfo, bound_target_view(WHOLE_TENANT):
        await secret_handoff_import(
            _operator(_TENANT_B), None, _import_params(exported["handoff_token"])
        )

    message = str(excinfo.value)
    assert "redirect" in message
    assert "HTTP 302" in message
    assert _STORE_TARGET in message
    assert "elsewhere.test.invalid" not in message
    # One request to the store, none to the address it pointed at.
    assert [str(req.url) for req in instances.remote_requests] == [
        f"{_STORE_A_URL}/v1/sys/wrapping/unwrap"
    ]
    assert instances.store_b.writes == []


async def test_import_sends_the_handoff_as_the_vault_token(
    instances: _Instances, store_target: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    with bound_target_view(WHOLE_TENANT):
        await secret_handoff_import(
            _operator(_TENANT_B), None, _import_params(exported["handoff_token"])
        )

    (request,) = instances.remote_requests
    assert request.method == "POST"
    assert str(request.url) == f"{_STORE_A_URL}/v1/sys/wrapping/unwrap"
    assert request.headers["X-Vault-Token"] == exported["handoff_token"]
    assert json.loads(request.content) == {}


# ---------------------------------------------------------------------------
# End to end through the dispatcher: two instances, two stores, two audits
# ---------------------------------------------------------------------------


async def test_move_between_two_stores_with_matching_audit_hashes(
    instances: _Instances, store_target: None, _registered_ops: None
) -> None:
    instances.on_a()
    exported = await _dispatch(
        _TENANT_A, "secret.handoff.export", {"from": _FROM, "reason": "move target db"}
    )
    assert exported.status == "ok", exported.error
    assert exported.result is not None
    token = exported.result["handoff_token"]

    instances.on_b()
    imported = await _dispatch(
        _TENANT_B,
        "secret.handoff.import",
        _import_params(
            token, expect_fingerprint=exported.result["value_fingerprint"], reason="move db"
        ),
    )
    assert imported.status == "ok", imported.error
    assert imported.result == {
        "status": "imported",
        "value_fingerprint": exported.result["value_fingerprint"],
        "length": len(_VALUE.encode()),
    }

    # The value moved from store A into store B; the two stores are separate.
    assert instances.store_b.kv[_SINK_PATH] == {"password": _VALUE}
    assert _SINK_PATH not in instances.store_a.kv
    assert instances.store_a.handoffs == {}

    # Each side wrote its own audit record; both carry the same fingerprint.
    export_rows = await _audit_rows("secret.handoff.export")
    import_rows = await _audit_rows("secret.handoff.import")
    assert len(export_rows) == 1
    assert len(import_rows) == 1
    assert export_rows[0].tenant_id == _TENANT_A
    assert import_rows[0].tenant_id == _TENANT_B
    fingerprint = exported.result["value_fingerprint"]
    assert export_rows[0].raw_payload["value_fingerprint"] == fingerprint
    assert import_rows[0].raw_payload["value_fingerprint"] == fingerprint

    # The caller got the handoff; the export's audit row keeps the other
    # fields and a fixed mark in its place.
    assert export_rows[0].raw_payload == {
        "status": "exported",
        "value_fingerprint": fingerprint,
        "length": len(_VALUE.encode()),
        "handoff_token": CALLER_ONLY_VALUE_MARK,
        "handoff_ttl_seconds": exported.result["handoff_ttl_seconds"],
    }
    # No audit row on either side holds the handoff, also not the import's
    # row of the call that used it.
    for row in (*export_rows, *import_rows):
        assert token not in json.dumps([row.payload, row.raw_payload], default=str)

    # The value is in no result and no audit column on either side, and
    # neither is its plain hash.
    for result in (exported, imported):
        assert _VALUE not in result.model_dump_json()
        assert _VALUE_SHA256 not in result.model_dump_json()
    for row in (*export_rows, *import_rows):
        assert _VALUE not in json.dumps(row.payload, default=str)
        assert _VALUE_SHA256 not in json.dumps(row.payload, default=str)
        assert _VALUE_SHA256 not in json.dumps(row.raw_payload, default=str)
        assert _VALUE not in json.dumps(row.raw_payload, default=str)


async def _row_blob(model: Any, key: UUID) -> str:
    async with get_sessionmaker()() as session:
        row = await session.get(model, key)
        assert row is not None
        columns = {c.key: getattr(row, c.key, None) for c in model.__mapper__.column_attrs}
    return json.dumps(columns, default=str)


_CALL = {"connector_id": "secret-broker-1.x", "op_id": "secret.handoff.export"}
_APPROVER_SUB = "approver-a"


def _switches(monkeypatch: pytest.MonkeyPatch, **on: bool) -> None:
    """Set the MCP switches by name (``status``, ``run``)."""
    names = {
        "status": "MCP_OWN_REQUEST_STATUS",
        "run": "MCP_RUN_APPROVED_REQUEST",
    }
    for key, env in names.items():
        monkeypatch.setenv(env, "true" if on.get(key) else "false")
    get_settings.cache_clear()


def _approver() -> Operator:
    return _operator(_TENANT_A).model_copy(
        update={"sub": _APPROVER_SUB, "tenant_role": TenantRole.TENANT_ADMIN}
    )


async def _approve_export_request(*, reveal: bool = False) -> UUID:
    """Ask for the export, approve it the inline and the background way; return the request."""
    params: dict[str, Any] = {"from": _FROM, **({"reveal_secret": True} if reveal else {})}
    # Only a call from a console value page makes a request with ``reveal_secret``.
    parked = await _dispatch(
        _TENANT_A, "secret.handoff.export", params, approved=False, web_session=reveal
    )
    assert parked.status == "awaiting_approval", parked.error
    request_id = UUID(parked.extras["approval_request_id"])
    if not reveal:
        assert parked.extras["requester_runs_once"] is True
        assert f"run_approved_request: {request_id}" in parked.extras["next_step"]
        assert f"--approval {request_id}" in parked.extras["next_step"]
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=_approver())
        await session.commit()
    assert waits_for_requester(request)
    inline = await resume_dispatch_after_approval(operator=_approver(), request=request)
    service = OperationRunService()
    run_id = await service.submit_approval_resume(_approver(), request, params=None)
    await service._store[run_id].task
    background = await service.poll(_approver(), run_id)
    # Approving ran nothing.
    assert inline.status == WAITING_FOR_REQUESTER
    assert background.result["status"] == WAITING_FOR_REQUESTER
    return request_id


async def _still_usable(request_id: UUID) -> bool:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row.resumed_at is None


async def _rest_run(operator: Operator, request_id: UUID, response: Response | None = None) -> Any:
    body = CallOperationBody(**_CALL, run_approved_request=request_id)
    return await post_call(body, None, response or Response(), operator=operator)  # type: ignore[arg-type]


async def _outcomes(path: str) -> list[str]:
    return sorted(str(row.payload["outcome"]) for row in await _audit_rows(path))


@pytest.mark.parametrize("status_on", [False, True])
async def test_a_status_call_on_an_approved_export_runs_nothing(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    status_on: bool,
) -> None:
    _switches(monkeypatch, status=status_on)
    instances.on_a()
    request_id = await _approve_export_request()
    asker = _operator(_TENANT_A)

    # approval_request_id keeps the meaning of its switch. It never runs the call.
    try:
        answer = await _call_operation_handler(
            asker, {**_CALL, "approval_request_id": str(request_id)}
        )
    except McpInvalidParamsError:
        assert not status_on
    else:
        assert status_on
        assert answer["status"] == "pending", answer
        assert "this tool cannot collect its answer" in answer["extras"]["next_step"]
        assert "run_approved_request" in answer["extras"]["next_step"]
    assert instances.store_a.handoffs == {}
    assert await _still_usable(request_id)

    # The one who asked runs it with run_approved_request: once, on REST.
    response = Response()
    ran = await _rest_run(asker, request_id, response)
    assert ran["status"] == "ok", ran
    assert ran["result"]["handoff_token"] in instances.store_a.handoffs
    assert response.headers["Cache-Control"] == "no-store"
    again = await _rest_run(asker, request_id)
    assert again["status"] == "denied"
    assert again["extras"]["error_code"] == "already_used"
    assert len(instances.store_a.handoffs) == 1


async def test_a_rest_run_of_an_approved_request_with_reveal_secret_is_refused(
    instances: _Instances, store_target: None, _registered_ops: None
) -> None:
    """``run_approved_request`` with ``reveal_secret: true`` runs nothing and uses up nothing."""
    instances.on_a()
    request_id = await _approve_export_request()
    asker = _operator(_TENANT_A)

    body = CallOperationBody(
        **_CALL, params={"reveal_secret": True}, run_approved_request=request_id
    )
    refused = await _run_approved_call(body, Response(), asker)

    assert refused["status"] == "denied"
    assert refused["extras"]["error_code"] == "reveal_console_only"
    assert refused["error"] == f"reveal_console_only: {reveal_refusal_text()}"
    assert instances.store_a.handoffs == {}
    assert await _still_usable(request_id)
    assert await _outcomes("approval.requester_run") == ["reveal_console_only"]

    # The same call without the flag still runs it once.
    ran = await _rest_run(asker, request_id)
    assert ran["status"] == "ok", ran
    assert ran["result"]["handoff_token"] in instances.store_a.handoffs


async def test_a_rest_run_with_reveal_secret_whose_refusal_row_fails_gives_the_audit_error(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The refusal leaves only after its row is saved; else the audit failure error, not a 500."""
    instances.on_a()
    request_id = await _approve_export_request()
    asker = _operator(_TENANT_A)
    saved_write = approval_queue._write_audit_row

    async def _fail(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("audit store down")

    body = CallOperationBody(
        **_CALL, params={"reveal_secret": True}, run_approved_request=request_id
    )
    monkeypatch.setattr(approval_queue, "_write_audit_row", _fail)
    answer = await _run_approved_call(body, Response(), asker)
    monkeypatch.setattr(approval_queue, "_write_audit_row", saved_write)

    assert answer["status"] == "error", answer
    assert answer["extras"]["error_code"] == "audit_commit_failed"
    assert answer["extras"]["execution_outcome"] == "not_started"
    assert answer["extras"]["retry"] is True
    assert reveal_refusal_text() not in str(answer)
    assert instances.store_a.handoffs == {}
    assert await _still_usable(request_id)


async def test_the_one_who_asked_runs_the_export_once_and_the_rest_is_refused(
    instances: _Instances, store_target: None, _registered_ops: None
) -> None:
    instances.on_a()
    request_id = await _approve_export_request()
    asker = _operator(_TENANT_A)

    # Another login of the tenant is refused and recorded; another tenant is
    # refused with no row; a send after the time is refused. Nothing ran.
    other = asker.model_copy(update={"sub": "someone-else"})
    other_tenant = _operator(_TENANT_B).model_copy(update={"sub": asker.sub})
    for caller, code in (
        (other, "not_request_owner"),
        (other_tenant, "approval_request_not_found"),
    ):
        refused = await _rest_run(caller, request_id)
        assert refused["status"] == "denied"
        assert refused["extras"]["error_code"] == code
    rows = await _audit_rows("approval.requester_run")
    assert [(row.operator_sub, row.payload["outcome"]) for row in rows] == [
        ("someone-else", "not_request_owner")
    ]
    assert rows[0].payload["approval_request_id"] == str(request_id)
    late = datetime.now(UTC) + timedelta(days=1)
    with pytest.raises(RevealFetchRefusedError) as excinfo:
        await run_once_for_requester(asker, request_id, way="call", now=late)
    assert excinfo.value.code == "window_passed"
    assert instances.store_a.handoffs == {}

    ran = await _rest_run(asker, request_id)
    token = ran["result"]["handoff_token"]

    # The token completes an import on the other instance.
    instances.on_b()
    imported = await _dispatch(_TENANT_B, "secret.handoff.import", _import_params(token))
    assert imported.status == "ok", imported.error

    # No stored place holds the token.
    rows = [
        *await _audit_rows("secret.handoff.export"),
        *await _audit_rows("approval.requester_run"),
    ]
    async with get_sessionmaker()() as session:
        runs = list((await session.scalars(select(OperationRun))).all())
    for blob in (
        await _row_blob(ApprovalRequest, request_id),
        *[await _row_blob(OperationRun, run.id) for run in runs],
        *(json.dumps([row.payload, row.raw_payload], default=str) for row in rows),
    ):
        assert token not in blob
        assert _VALUE not in blob


async def test_two_sends_at_once_write_one_run_and_one_refusal(
    instances: _Instances, store_target: None, _registered_ops: None
) -> None:
    instances.on_a()
    request_id = await _approve_export_request()
    asker = _operator(_TENANT_A)

    answers = await asyncio.gather(_rest_run(asker, request_id), _rest_run(asker, request_id))

    assert sorted(answer["status"] for answer in answers) == ["denied", "ok"]
    assert len(instances.store_a.handoffs) == 1
    assert await _outcomes("approval.requester_run") == ["already_used", "run"]


async def test_on_mcp_the_run_needs_its_switch_and_the_wait_says_so(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    instances.on_a()
    asker = _operator(_TENANT_A)
    params = {"from": _FROM}

    # Switch off: the waiting answer says this tool cannot collect it, and
    # the input is refused.
    _switches(monkeypatch)
    waiting = await _call_operation_handler(asker, {**_CALL, "params": params})
    request_id = waiting["extras"]["approval_request_id"]
    step = waiting["extras"]["next_step"]
    assert "this tool cannot collect its answer" in step
    assert f"--approval {request_id}" in step
    with pytest.raises(McpInvalidParamsError):
        await _call_operation_handler(asker, {**_CALL, "run_approved_request": request_id})

    # Switch on: the waiting answer names the input, and it runs once.
    _switches(monkeypatch, run=True)
    waiting = await _call_operation_handler(asker, {**_CALL, "params": params})
    step = waiting["extras"]["next_step"]
    assert f"run_approved_request: {waiting['extras']['approval_request_id']}" in step
    assert "cannot collect" not in step
    request_id = str(await _approve_export_request())
    refused = await _call_operation_handler(
        _approver(), {**_CALL, "run_approved_request": request_id}
    )
    assert refused["extras"]["error_code"] == "not_request_owner"
    answer = await _call_operation_handler(asker, {**_CALL, "run_approved_request": request_id})
    assert answer["status"] == "ok", answer
    assert answer["result"]["handoff_token"] in instances.store_a.handoffs


def test_the_mcp_text_of_run_approved_request_has_the_words_of_the_rest_field() -> None:
    words = "after the approval, send the same `connector_id` and `op_id`"

    assert words in (CallOperationBody.model_fields["run_approved_request"].description or "")
    assert words in _PROPERTY["description"]
    assert "second person" not in _PROPERTY["description"]


@pytest.mark.parametrize("status_on", [False, True])
async def test_an_export_asked_with_reveal_gives_the_token_only_on_the_value_page(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    status_on: bool,
) -> None:
    _switches(monkeypatch, status=status_on, run=True)
    instances.on_a()
    request_id = await _approve_export_request(reveal=True)
    asker = _operator(_TENANT_A)

    # run_approved_request is refused, and uses nothing up.
    refused = await _rest_run(asker, request_id)
    assert refused["extras"]["error_code"] == "is_a_reveal"
    assert await _still_usable(request_id)

    # The MCP input is refused: as bad input, or with the console-only answer
    # while the status switch is on.
    try:
        answer = await _call_operation_handler(
            asker, {**_CALL, "approval_request_id": str(request_id)}
        )
    except McpInvalidParamsError:
        assert not status_on
    else:
        assert status_on
        assert answer["status"] == "denied", answer
        assert answer["extras"]["error_code"] == "reveal_console_only", answer
        assert reveal_refusal_text() in answer["error"]
    assert instances.store_a.handoffs == {}
    assert await _still_usable(request_id)

    # The value page gives the token.
    fetched = await fetch_approved_reveal(_in_console(asker), request_id, console_value_page=True)
    assert fetched.status == "ok", fetched.error
    assert isinstance(fetched.result, dict)
    assert fetched.result["handoff_token"] in instances.store_a.handoffs


async def test_the_approver_reads_the_next_step_on_rest(
    instances: _Instances, store_target: None, _registered_ops: None
) -> None:
    instances.on_a()
    parked = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": _FROM}, approved=False)
    request_id = UUID(parked.extras["approval_request_id"])

    # A person who just signed in for the approve.
    signed_in = _approver().model_copy(
        update={
            "auth_time": int(time.time()),
            "sid": str(uuid4()),
            "azp": "meho-cli-approve",
            "acr": "1",
        }
    )
    decided = await decide_approval_request(
        request_id,
        DecideRequestBody(decision="approved"),
        Request({"type": "http", "headers": []}),
        operator=signed_in,
    )

    assert decided.dispatch_status == WAITING_FOR_REQUESTER
    assert decided.dispatch_next_step is not None
    assert f"run_approved_request: {request_id}" in decided.dispatch_next_step
    assert f"--approval {request_id}" in decided.dispatch_next_step
    assert instances.store_a.handoffs == {}


async def _decide_as_signed_in_approver(request_id: UUID) -> Any:
    """Approve *request_id* on REST as a person who just signed in for the approve."""
    signed_in = _approver().model_copy(
        update={
            "auth_time": int(time.time()),
            "sid": str(uuid4()),
            "azp": "meho-cli-approve",
            "acr": "1",
        }
    )
    return await decide_approval_request(
        request_id,
        DecideRequestBody(decision="approved"),
        Request({"type": "http", "headers": []}),
        operator=signed_in,
    )


async def test_the_approval_of_an_export_asked_with_reveal_runs_nothing(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
) -> None:
    instances.on_a()
    params = {"from": _FROM, "reveal_secret": True}
    parked = await _dispatch(
        _TENANT_A, "secret.handoff.export", params, approved=False, web_session=True
    )
    request_id = UUID(parked.extras["approval_request_id"])

    decided = await _decide_as_signed_in_approver(request_id)

    # The approval runs nothing.
    assert decided.dispatch_status == WAITING_FOR_REQUESTER
    assert decided.dispatch_next_step is not None
    assert instances.store_a.handoffs == {}

    # The value page gives the token.
    asker = _operator(_TENANT_A)
    fetched = await fetch_approved_reveal(_in_console(asker), request_id, console_value_page=True)
    assert fetched.status == "ok", fetched.error
    assert isinstance(fetched.result, dict)
    assert fetched.result["handoff_token"] in instances.store_a.handoffs


async def test_a_hosted_wait_that_ended_says_to_ask_again(
    instances: _Instances, _registered_ops: None
) -> None:
    instances.on_a()
    parked = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": _FROM}, approved=False)

    answer = await resume_or_surface_awaiting_approval(
        operator=_operator(_TENANT_A),
        call_arguments={**_CALL, "params": {"from": _FROM}},
        awaiting_envelope=parked.model_dump(mode="json"),
        timeout_seconds=0.05,
    )

    assert answer["extras"]["error_code"] == "awaiting_approval_timeout"
    assert answer["extras"]["next_step"] == HOSTED_WAIT_ENDED_STEP
    assert "run_approved_request" not in json.dumps(answer)


@pytest.mark.parametrize(
    ("reveal", "path"), [(False, "approval.requester_run"), (True, "approval.reveal")]
)
async def test_a_cancel_after_the_claim_keeps_the_row_of_the_try(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    reveal: bool,
    path: str,
) -> None:
    instances.on_a()
    request_id = await _approve_export_request(reveal=reveal)
    asker = _operator(_TENANT_A)
    way = "reveal" if reveal else "call"

    async def cancelled(**_kwargs: Any) -> Any:
        raise asyncio.CancelledError

    monkeypatch.setattr(approval_queue, "_dispatch_resume_with_bound_context", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await run_once_for_requester(
            _in_console(asker), request_id, console_value_page=True, way=way
        )

    # The approval is used, and its row names the try that used it.
    assert not await _still_usable(request_id)
    rows = await _audit_rows(path)
    assert [(row.operator_sub, row.payload["outcome"]) for row in rows] == [(asker.sub, "run")]
    assert rows[0].payload["approval_request_id"] == str(request_id)
    with pytest.raises(RevealFetchRefusedError) as excinfo:
        await run_once_for_requester(
            _in_console(asker), request_id, console_value_page=True, way=way
        )
    assert excinfo.value.code == "already_used"
    assert await _outcomes(path) == ["already_used", "run"]


@pytest.mark.parametrize(
    ("reveal", "path"), [(False, "approval.requester_run"), (True, "approval.reveal")]
)
async def test_a_cancel_after_a_refused_claim_keeps_the_row_of_the_try(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    reveal: bool,
    path: str,
) -> None:
    instances.on_a()
    request_id = await _approve_export_request(reveal=reveal)
    asker = _operator(_TENANT_A)
    way = "reveal" if reveal else "call"

    # MEHO was updated after the approval: the run is refused, and the
    # refusal takes the one-run claim. The task is cancelled right after it.
    monkeypatch.setattr(approval_queue, "running_release_id", lambda: "release-after-approval")

    async def cancelled(_request: Any) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(approval_queue, "_discard_refused_handoff", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await run_once_for_requester(
            _in_console(asker), request_id, console_value_page=True, way=way
        )

    # The approval is used, and its row names the try and the refusal.
    assert not await _still_usable(request_id)
    rows = await _audit_rows(path)
    assert [(row.operator_sub, row.payload["outcome"]) for row in rows] == [
        (asker.sub, "release_changed_while_waiting")
    ]
    assert rows[0].payload["approval_request_id"] == str(request_id)
    assert instances.store_a.handoffs == {}
    # Nothing ran, so the stored result is not "uncertain".
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        assert row.resume_result is not None
        assert row.resume_result["extras"]["error_code"] == "run_ended_without_outcome"
        assert "execution_outcome" not in row.resume_result["extras"]


def _is_the_console_only_refusal(answer: dict[str, Any]) -> None:
    """The fixed refusal of a call that names a request stored with ``reveal_secret``."""
    assert answer["status"] == "denied", answer
    assert answer["error"] == f"reveal_console_only: {reveal_refusal_text()}"
    assert "result_state" not in answer["extras"]
    assert "run_ended_without_outcome" not in json.dumps(answer)


async def _stored_result(request_id: UUID) -> dict[str, Any]:
    """The result MEHO stored on the request. The web console reads it."""
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert row.resume_result is not None
    stored: dict[str, Any] = row.resume_result
    return stored


@pytest.mark.parametrize("reveal", [False, True])
async def test_a_status_read_after_a_cancel_says_the_approval_was_used(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    reveal: bool,
) -> None:
    _switches(monkeypatch, status=True, run=True)
    instances.on_a()
    request_id = await _approve_export_request(reveal=reveal)
    asker = _operator(_TENANT_A)

    async def cancelled(**_kwargs: Any) -> Any:
        raise asyncio.CancelledError

    monkeypatch.setattr(approval_queue, "_dispatch_resume_with_bound_context", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await run_once_for_requester(
            _in_console(asker),
            request_id,
            console_value_page=True,
            way="reveal" if reveal else "call",
        )

    status = await _call_operation_handler(asker, {**_CALL, "approval_request_id": str(request_id)})

    # It does not say the operation is running, and names no step to run it.
    text = json.dumps(status)
    assert "is running" not in text
    assert "run_approved_request" not in text
    assert "/reveal" not in text
    assert "--approval" not in text
    if reveal:
        # A request stored with ``reveal_secret`` gets no state on MCP. The
        # stored result still says that the approval was used.
        _is_the_console_only_refusal(status)
        stored = await _stored_result(request_id)
        assert stored["extras"]["error_code"] == "run_ended_without_outcome"
        assert "The approval was used" in stored["error"]
        assert stored["extras"]["execution_outcome"] == "uncertain"
        return
    # The status says the approval was used and no outcome was recorded.
    assert status["status"] == "error", status
    assert status["extras"]["error_code"] == "run_ended_without_outcome"
    assert "The approval was used" in status["error"]
    # An export changes something: MEHO does not know if it happened.
    assert status["extras"]["result_state"] == "uncertain"
    assert status["extras"]["remediation"].startswith("MEHO does not know")


class _CommitFailedError(Exception):
    """The commit of the one-run claim fails: its transaction rolls back."""


@pytest.mark.parametrize("other_claims", [False, True])
@pytest.mark.parametrize("reveal", [False, True])
async def test_a_claim_whose_commit_fails_stores_no_result(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    reveal: bool,
    other_claims: bool,
) -> None:
    _switches(monkeypatch, status=True, run=True)
    instances.on_a()
    request_id = await _approve_export_request(reveal=reveal)
    asker = _operator(_TENANT_A)
    way = "reveal" if reveal else "call"
    real_claim = approval_queue.claim_resume

    async def claim_whose_commit_fails(claim_id: UUID, **kwargs: Any) -> bool:
        on_claim = kwargs.pop("on_claim")

        async def write_then_fail(session: Any) -> None:
            await on_claim(session)
            raise _CommitFailedError

        try:
            return await real_claim(claim_id, on_claim=write_then_fail, **kwargs)
        finally:
            if other_claims:
                # Another resumer wins the claim before this try ends.
                assert await real_claim(claim_id)

    monkeypatch.setattr(approval_queue, "claim_resume", claim_whose_commit_fails)
    with pytest.raises(_CommitFailedError):
        await run_once_for_requester(
            _in_console(asker), request_id, console_value_page=True, way=way
        )
    monkeypatch.setattr(approval_queue, "claim_resume", real_claim)

    # This try did not take the claim, so it stored no result.
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        assert row.resume_result is None
    status = await _call_operation_handler(asker, {**_CALL, "approval_request_id": str(request_id)})
    assert "run_ended_without_outcome" not in json.dumps(status)
    assert "The approval was used" not in json.dumps(status)
    if other_claims:
        return
    # The approval is unused, and the next run works as a first run.
    assert await _still_usable(request_id)
    result = await run_once_for_requester(
        _in_console(asker), request_id, console_value_page=True, way=way
    )
    assert result.status == "ok", result.error
    assert len(instances.store_a.handoffs) == 1
    assert await _outcomes(f"approval.{'reveal' if reveal else 'requester_run'}") == ["run"]


@pytest.mark.parametrize("reveal", [False, True])
async def test_a_cancel_inside_the_claim_after_its_commit_stores_the_result(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    reveal: bool,
) -> None:
    _switches(monkeypatch, status=True, run=True)
    instances.on_a()
    request_id = await _approve_export_request(reveal=reveal)
    asker = _operator(_TENANT_A)
    real_claim = approval_queue.claim_resume

    async def claim_then_cancel(claim_id: UUID, **kwargs: Any) -> bool:
        await real_claim(claim_id, **kwargs)
        raise asyncio.CancelledError

    monkeypatch.setattr(approval_queue, "claim_resume", claim_then_cancel)
    with pytest.raises(asyncio.CancelledError):
        await run_once_for_requester(
            _in_console(asker),
            request_id,
            console_value_page=True,
            way="reveal" if reveal else "call",
        )

    # The claim is committed, so the stored result says the approval was used.
    assert not await _still_usable(request_id)
    stored = await _stored_result(request_id)
    assert stored["extras"]["error_code"] == "run_ended_without_outcome", stored
    status = await _call_operation_handler(asker, {**_CALL, "approval_request_id": str(request_id)})
    assert "is running" not in json.dumps(status)
    if reveal:
        # A request stored with ``reveal_secret`` gets no state on MCP.
        _is_the_console_only_refusal(status)
    else:
        assert status["extras"]["error_code"] == "run_ended_without_outcome", status


#: The response size limit of the size tests, and a handoff token that makes
#: the answer of the export just over it (the answer counts the token twice
#: on MCP: in the text block and in ``structuredContent``).
_SIZE_LIMIT = 2048
_JUST_OVER = 410


def _mcp_run(operator: Operator, request_id: UUID) -> tuple[dict[str, Any], int]:
    """Send the run on the MCP route; return the answer and the bytes of its two blocks."""
    call = {
        "name": "call_operation",
        "arguments": {**_CALL, "run_approved_request": str(request_id)},
    }
    try:
        with _mcp_client(operator) as client:
            sent = post_mcp(
                client, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call}
            )
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)
    result = sent.json()["result"]
    (block,) = result["content"]
    structured = result["structuredContent"]
    size = len(block["text"].encode()) + len(
        json.dumps(structured, separators=(",", ":"), ensure_ascii=False).encode()
    )
    return structured, size


@pytest.mark.parametrize("token_length", [_JUST_OVER, 2048])
@pytest.mark.parametrize("over", ["rest", "mcp"])
async def test_an_answer_over_the_size_limit_is_not_sent_and_not_kept(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    over: str,
    token_length: int,
) -> None:
    _switches(monkeypatch, run=True)
    monkeypatch.setenv("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", str(_SIZE_LIMIT))
    get_settings.cache_clear()
    long_token = "wrap-" + "x" * token_length

    def long_wrap(self: _FakeStoreClient, payload: dict[str, Any], ttl: int) -> dict[str, Any]:
        self.store.handoffs[long_token] = dict(payload)
        return {"wrap_info": {"token": long_token, "ttl": ttl}}

    monkeypatch.setattr(_FakeStoreClient, "_wrap", long_wrap)
    instances.on_a()
    request_id = await _approve_export_request()
    asker = _operator(_TENANT_A)

    response = Response()
    if over == "rest":
        answer = await _rest_run(asker, request_id, response)
        size = len(json.dumps(answer, separators=(",", ":"), ensure_ascii=False).encode())
    else:
        answer, size = _mcp_run(asker, request_id)

    # The receipt the caller gets fits the limit, as sent and as MEHO counts it.
    assert size <= _SIZE_LIMIT
    assert measure_delivered_wire_bytes(answer) <= _SIZE_LIMIT
    if token_length == _JUST_OVER:
        assert answer["extras"]["delivered_bytes"] <= _SIZE_LIMIT + 16
    # The caller gets the fixed receipt: no part of the answer, and the next step.
    assert answer["status"] == "ok"
    assert answer["delivery"] == "unavailable"
    assert answer["result"] is None
    assert answer["handle"] is None
    assert answer["extras"]["delivery_max_bytes"] == _SIZE_LIMIT
    assert answer["extras"]["delivered_bytes"] > _SIZE_LIMIT
    assert "send a new call without `run_approved_request`" in answer["extras"]["next_step"]
    assert "remediation" not in answer["extras"]
    assert long_token not in json.dumps(answer)
    assert "Cache-Control" not in response.headers
    # The approval is used; the try's rows say why, with the sizes only.
    assert not await _still_usable(request_id)
    rows = await _audit_rows("approval.requester_run")
    assert sorted(row.payload["outcome"] for row in rows) == ["answer_too_large", "run"]
    too_large = next(row for row in rows if row.payload["outcome"] == "answer_too_large")
    assert too_large.payload["delivery_max_bytes"] == _SIZE_LIMIT
    assert too_large.payload["delivered_bytes"] == answer["extras"]["delivered_bytes"]
    # No stored place holds the token.
    stored_rows = [*rows, *await _audit_rows("secret.handoff.export")]
    async with get_sessionmaker()() as session:
        runs = list((await session.scalars(select(OperationRun))).all())
    for blob in (
        await _row_blob(ApprovalRequest, request_id),
        *[await _row_blob(OperationRun, run.id) for run in runs],
        *(json.dumps([row.payload, row.raw_payload], default=str) for row in stored_rows),
    ):
        assert long_token not in blob


async def test_a_status_read_while_the_run_goes_names_no_step_to_run_it(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _switches(monkeypatch, status=True, run=True)
    instances.on_a()
    request_id = await _approve_export_request()
    asker = _operator(_TENANT_A)
    status_call = {**_CALL, "approval_request_id": str(request_id)}

    # Before the claim, the status names the step.
    before = await _call_operation_handler(asker, status_call)
    assert f"run_approved_request: {request_id}" in before["extras"]["next_step"]

    started, go = asyncio.Event(), asyncio.Event()
    run = approval_queue._dispatch_resume_with_bound_context

    async def slow(**kwargs: Any) -> Any:
        started.set()
        await go.wait()
        return await run(**kwargs)

    monkeypatch.setattr(approval_queue, "_dispatch_resume_with_bound_context", slow)
    first = asyncio.create_task(_rest_run(asker, request_id))
    await started.wait()

    # While the first call runs, and after it, no answer says to run it again.
    during = await _call_operation_handler(asker, status_call)
    assert during["extras"]["result_state"] == "started"
    assert "run_approved_request" not in json.dumps(during)
    assert "did not run" not in during["extras"]["next_step"]
    go.set()
    ran = await first
    assert ran["status"] == "ok", ran
    after = await _call_operation_handler(asker, status_call)
    assert "run_approved_request" not in json.dumps(after)
    assert ran["result"]["handoff_token"] not in json.dumps(after)


@pytest.mark.parametrize("decision", ["rejected", "expired", "withdrawn"])
async def test_a_hosted_wait_that_ends_without_a_run_names_no_step_to_run_it(
    instances: _Instances,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    decision: str,
) -> None:
    instances.on_a()
    parked = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": _FROM}, approved=False)
    assert parked.extras["requester_runs_once"] is True
    monkeypatch.setattr(
        approval_wait, "wait_for_approval_decision", AsyncMock(return_value=decision)
    )

    answer = await resume_or_surface_awaiting_approval(
        operator=_operator(_TENANT_A),
        call_arguments={**_CALL, "params": {"from": _FROM}},
        awaiting_envelope=parked.model_dump(mode="json"),
        timeout_seconds=5,
    )

    assert answer["extras"]["error_code"] == f"approval_{decision}"
    assert "next_step" not in answer["extras"]
    assert "requester_runs_once" not in answer["extras"]
    assert "run_approved_request" not in json.dumps(answer)


def _mcp_client(operator: Operator) -> TestClient:
    async def verified() -> Operator:
        return operator

    app.dependency_overrides[verify_mcp_jwt_and_bind] = verified
    return TestClient(app)


@pytest.mark.parametrize("run_on", [False, True])
async def test_the_mcp_answers_show_the_run_field_only_with_its_switch(
    instances: _Instances,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
    run_on: bool,
) -> None:
    _switches(monkeypatch, run=run_on)
    instances.on_a()
    call = {"name": "call_operation", "arguments": {**_CALL, "params": {"from": _FROM}}}
    try:
        with _mcp_client(_operator(_TENANT_A)) as client:
            listed = post_mcp(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            called = post_mcp(
                client, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call}
            )
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)

    tools = {tool["name"]: tool for tool in listed.json()["result"]["tools"]}
    assert ("run_approved_request" in json.dumps(tools["call_operation"])) is run_on
    extras = called.json()["result"]["structuredContent"]["extras"]
    assert extras["error_code"] == "awaiting_approval"
    assert ("requester_runs_once" in extras) is run_on
    if run_on:
        assert extras["requester_runs_once"] is True
        assert "run_approved_request" in extras["next_step"]
    else:
        assert "this tool cannot collect its answer" in extras["next_step"]


def test_only_declared_top_level_fields_get_the_mark() -> None:
    answer = {"status": "exported", "handoff_token": "t", "nested": {"handoff_token": "n"}}
    assert without_caller_only_fields("secret.handoff.export", answer) == {
        "status": "exported",
        "handoff_token": CALLER_ONLY_VALUE_MARK,
        "nested": {"handoff_token": "n"},
    }
    assert without_caller_only_fields("secret.handoff.import", answer) is answer
    assert without_caller_only_fields("secret.handoff.export", ["t"]) == ["t"]


async def test_both_steps_wait_for_approval(
    instances: _Instances,
    store_target: None,
    _registered_ops: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()

    instances.on_a()
    export = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": _FROM}, approved=False)
    assert export.status == "awaiting_approval", export.error
    assert instances.store_a.handoffs == {}

    instances.on_b()
    imported = await _dispatch(
        _TENANT_B, "secret.handoff.import", _import_params("some-handoff"), approved=False
    )
    assert imported.status == "awaiting_approval", imported.error
    assert instances.store_a.unwrap_calls == 0
    assert instances.store_b.writes == []
    # The waiting import's request row does not hold the handoff it got.
    request_blob = await _row_blob(ApprovalRequest, UUID(imported.extras["approval_request_id"]))
    assert "some-handoff" not in request_blob


# ---------------------------------------------------------------------------
# Failures through the dispatcher: the message is withheld, the remediation stays
# ---------------------------------------------------------------------------


def _assert_message_withheld(result: OperationResult, exception_class: str) -> str:
    """Both ops send a secret, so the raised message is withheld. Return the remediation."""
    assert result.status == "error"
    assert result.error == f"connector_error: {exception_class}"
    assert result.extras["exception_class"] == exception_class
    assert result.extras["exception_message"] == VENDOR_TEXT_WITHHELD
    remediation = result.extras["remediation"]
    assert isinstance(remediation, str) and remediation
    assert _VALUE not in result.model_dump_json()
    return remediation


async def test_dispatch_import_wrong_address_names_store_path_and_next_step(
    instances: _Instances, _registered_ops: None
) -> None:
    exported = await _export_on_a(instances)
    await _seed_target(_STORE_TARGET, product="vault", host="wrong-host.test.invalid")
    instances.on_b()

    result = await _dispatch(
        _TENANT_B, "secret.handoff.import", _import_params(exported["handoff_token"])
    )

    remediation = _assert_message_withheld(result, "SecretHandoffUnreachableError")
    assert _STORE_TARGET in remediation
    assert "wrong-host.test.invalid" in remediation
    assert "sys/wrapping/unwrap" in remediation
    assert "check the address" in remediation
    assert "same handoff" in remediation
    assert exported["handoff_token"] not in result.model_dump_json()
    assert instances.store_b.writes == []


async def test_dispatch_export_refused_first_login_names_store_and_source(
    instances: _Instances, _registered_ops: None
) -> None:
    """The store refuses the login for the source read, before anything is read."""
    instances.on_a()
    instances.store_a.login_exc = hvac.exceptions.Forbidden("role denied")

    result = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": _FROM})

    remediation = _assert_message_withheld(result, "SecretHandoffRefusedError")
    assert "this instance's secret store" in remediation
    assert _FROM in remediation
    assert "refused the login" in remediation
    assert "Vault role" in remediation
    assert "secret.handoff.export again" in remediation
    assert "role denied" not in remediation
    assert instances.store_a.handoffs == {}


async def test_dispatch_export_unreachable_store_names_store_and_source(
    instances: _Instances, _registered_ops: None
) -> None:
    """The store cannot be reached for the source read: a plain error, no handoff."""
    instances.on_a()
    instances.store_a.login_exc = requests.exceptions.ConnectionError("connection refused")

    result = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": _FROM})

    remediation = _assert_message_withheld(result, "SecretHandoffUnreachableError")
    assert "could not reach this instance's secret store" in remediation
    assert _FROM in remediation
    assert "check the address and the network" in remediation
    assert "secret.handoff.export again" in remediation
    assert "connection refused" not in remediation
    assert instances.store_a.handoffs == {}


async def test_dispatch_export_foreign_source_names_tenant_path(
    instances: _Instances, _registered_ops: None
) -> None:
    instances.on_a()
    foreign = f"vault:tenants/{_TENANT_B}/targets/db#password"

    result = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": foreign})

    remediation = _assert_message_withheld(result, "SecretHandoffRefusedError")
    assert foreign in remediation
    assert "tenant path" in remediation
    assert "secret.handoff.export again" in remediation
    assert instances.store_a.handoffs == {}


async def test_dispatch_export_refused_by_the_store_names_store_and_path(
    instances: _Instances, _registered_ops: None
) -> None:
    instances.on_a()
    instances.store_a.wrap_exc = hvac.exceptions.Forbidden("permission denied")

    result = await _dispatch(_TENANT_A, "secret.handoff.export", {"from": _FROM})

    remediation = _assert_message_withheld(result, "SecretHandoffRefusedError")
    assert "this instance's secret store" in remediation
    assert "sys/wrapping/wrap" in remediation
    assert "secret.handoff.export again" in remediation
    assert "permission denied" not in remediation


async def test_dispatch_import_used_handoff_says_make_a_new_one(
    instances: _Instances, store_target: None, _registered_ops: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    params = _import_params(exported["handoff_token"])
    first = await _dispatch(_TENANT_B, "secret.handoff.import", params)
    assert first.status == "ok", first.error

    second = await _dispatch(_TENANT_B, "secret.handoff.import", params)

    remediation = _assert_message_withheld(second, "SecretHandoffInvalidError")
    assert _STORE_TARGET in remediation
    assert "sys/wrapping/unwrap" in remediation
    assert "already used" in remediation
    assert "secret.handoff.export" in remediation
    assert exported["handoff_token"] not in second.model_dump_json()
    assert len(instances.store_b.writes) == 1


async def test_dispatch_import_refused_sink_login_keeps_no_sink_text(
    instances: _Instances, store_target: None, _registered_ops: None
) -> None:
    exported = await _export_on_a(instances)
    instances.on_b()
    instances.store_b.login_exc = hvac.exceptions.Forbidden("role denied")

    result = await _dispatch(
        _TENANT_B, "secret.handoff.import", _import_params(exported["handoff_token"])
    )

    remediation = _assert_message_withheld(result, "SecretHandoffSinkWriteError")
    assert f"vault:{_SINK_PATH}#password" in remediation
    assert "handoff was used" in remediation
    assert "new handoff" in remediation
    assert "role denied" not in remediation


# ---------------------------------------------------------------------------
# Approval previews: addresses only, never the handoff
# ---------------------------------------------------------------------------


def _preview_ctx(params: dict[str, Any]) -> PreviewContext:
    return PreviewContext(
        descriptor=None,  # the builders read params only
        connector_instance=None,
        operator=_operator(_TENANT_B),
        target=None,
        params=params,
    )


async def test_import_preview_never_shows_the_handoff() -> None:
    token = f"wrap-{secrets.token_hex(8)}"
    with bound_target_view(WHOLE_TENANT):
        preview = await build_secret_handoff_import_preview(
            _preview_ctx(_import_params(token, expect_fingerprint="A" * 64, reason="move db"))
        )
    assert preview == {
        "action": "secret.handoff.import",
        "store_target": _STORE_TARGET,
        "sink": {"kind": "vault", "ref": f"{_SINK_PATH}#password"},
        "expect_fingerprint": "a" * 64,
        "reason": "move db",
    }
    assert token not in json.dumps(preview)


async def test_export_preview_shows_source_and_life() -> None:
    preview = await build_secret_handoff_export_preview(
        _preview_ctx({"from": _FROM, "ttl_seconds": 600})
    )
    assert preview == {
        "action": "secret.handoff.export",
        "source": {"kind": "vault", "ref": f"{_SOURCE_PATH}#password"},
        "handoff_ttl_seconds": 600,
    }
