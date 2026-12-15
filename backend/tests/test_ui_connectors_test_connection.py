# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests of the "Test connection" button on the target page.

``POST /ui/connectors/{name}/test-connection`` runs three steps: the
credential, the product and version, and a first read. The harness is the one
of the Operations page tests: a small app with the console session and CSRF
layers, and a recording connector that serves one ingested ``safe`` read.
The secret store is faked at ``call_operation`` of the Vault page, as in the
credential card tests.
"""

from __future__ import annotations

import asyncio
import html
import ipaddress
import socket
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import asyncssh
import httpx
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from starlette.exceptions import HTTPException as StarletteHTTPException
from structlog.testing import capture_logs

from meho_backplane import op_classes
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors._shared import credential_backend, dial_guard
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.vault_creds import (
    TargetSecretForbiddenError,
    TargetSecretNotFoundError,
    load_vault_secret_data,
)
from meho_backplane.connectors.linux.connector import LinuxSshConnector
from meho_backplane.connectors.postgres.connector import PostgresConnector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult
from meho_backplane.connectors.target_form import CredentialField, CredentialWay
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    OperationPolicyOverride,
    TenantOperationSetting,
)
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import _left_out
from meho_backplane.operations.result_query import ResultHandleNotFoundError
from meho_backplane.settings import get_settings
from meho_backplane.targets.ssrf_guard import (
    TargetDestinationBlockedError,
    assert_public_destination,
)
from meho_backplane.ui.error_pages import web_http_exception_handler, web_server_error_handler
from tests._confirmed_facts import confirmed_facts
from tests._log_marker import SYSTEM_TEXT, as_uvicorn_serves, marker_check, system_text_error
from tests.test_ui_operations import (  # noqa: F401  (_bff_env is an autouse fixture)
    _OP_ADMIN,
    _OP_OPERATOR,
    _TENANT_A,
    _bff_env,
    _client_with_role_and_csrf,
    _csrf_headers,
    _RecordingHttpConnector,
    _seed_tenant,
)

_PASSWORD = "made-up-password-9f3"
_PING = "GET:/ping"
_LIST = "GET:/things"
_VERSIONS = "meho_backplane.ui.routes.vault.routes.call_operation"
_READ = "meho_backplane.ui.routes.connectors.connection_check.call_operation"
_VAULT_ID = "meho_backplane.ui.routes.connectors.connection_check._vault_connector_id"
_FORGET = "meho_backplane.api.v1.targets.forget_target_in_connectors"
_HANDLE_READ = "meho_backplane.ui.routes.connectors.credential_plan.run_result_query"
_ROUTER_RESOLVE = "meho_backplane.ui.routes.connectors.connection_router.resolve_target"
#: The connect-time refusal of a name that does not resolve; the suite turns it off.
_REAL_UNRESOLVED = dial_guard._unresolved


def _fingerprint(version: str = "3.1", *, reachable: bool = True) -> FingerprintResult:
    return FingerprintResult(
        vendor="Acme",
        product="tcprod",
        version=version,
        reachable=reachable,
        probed_at=datetime.now(UTC),
        probe_method="test",
    )


class _Base(_RecordingHttpConnector):
    product = "tcprod"
    version = "3"
    impl_id = "tcprod-rest"
    supported_version_range = ">=3,<4"
    credential_ways = ()
    fingerprint_error: BaseException | None = None
    fingerprint_result: FingerprintResult | None = None

    async def fingerprint(  # type: ignore[override]
        self, target: Any, operator: Any = None
    ) -> FingerprintResult:
        if self.fingerprint_error is not None:
            raise self.fingerprint_error
        return self.fingerprint_result or _fingerprint()


class _WithTestRead(_Base):
    test_operation = _PING


class _WithoutTestRead(_Base):
    pass


class _NeedsCredential(_WithTestRead):
    credential_ways = (
        CredentialWay(
            key="password",
            label="Password",
            fields=(CredentialField(name="password", label="Password"),),
        ),
    )


def _register(cls: type[_Base]) -> type[_Base]:
    register_connector_v2(product="tcprod", version="3", impl_id="tcprod-rest", cls=cls)
    return cls


def _op_row(
    op_id: str,
    *,
    schema: dict[str, Any] | None = None,
    safety_level: str = "safe",
    requires_approval: bool = False,
    is_enabled: bool = True,
    tenant_id: uuid.UUID | None = None,
) -> EndpointDescriptor:
    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        product="tcprod",
        version="3",
        impl_id="tcprod-rest",
        op_id=op_id,
        source_kind="ingested",
        method="GET",
        path=op_id.split(":", 1)[1],
        summary=f"Summary of {op_id}.",
        description="A test read.",
        parameter_schema=schema or {"type": "object", "properties": {}},
        safety_level=safety_level,
        requires_approval=requires_approval,
        is_enabled=is_enabled,
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts("GET"),
    )


def _add(*rows: Any) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add_all(rows)

    asyncio.run(_do())


def _seed_op(op_id: str, **kwargs: Any) -> None:
    _add(_op_row(op_id, **kwargs))


def _op_key(op_id: str) -> dict[str, Any]:
    return {"product": "tcprod", "version": "3", "impl_id": "tcprod-rest", "op_id": op_id}


def _seed_target(
    name: str = "tc-1",
    *,
    secret_ref: str | None = None,
    product: str = "tcprod",
    secret_field_map: dict[str, str] | None = None,
    host: str = "host.example.test",
) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TargetORM(
                    id=uuid.uuid4(),
                    tenant_id=_TENANT_A,
                    name=name,
                    aliases=[],
                    product=product,
                    version="3",
                    host=host,
                    port=443,
                    secret_ref=secret_ref,
                    auth_model="shared_service_account",
                    vpn_required=False,
                    extras={},
                    secret_field_map=secret_field_map,
                )
            )

    asyncio.run(_do())


def _load_target(name: str = "tc-1") -> TargetORM:
    async def _do() -> TargetORM:
        async with get_sessionmaker()() as session:
            return (
                await session.execute(select(TargetORM).where(TargetORM.name == name))
            ).scalar_one()

    return asyncio.run(_do())


def _audit_op_ids() -> list[str]:
    async def _do() -> list[str]:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(AuditLog))).scalars().all()
            return [str(r.payload.get("op_id")) for r in rows if r.payload]

    return asyncio.run(_do())


def _post(
    role: TenantRole = TenantRole.TENANT_ADMIN,
    name: str = "tc-1",
    data: dict[str, str] | None = None,
) -> Any:
    sub = _OP_ADMIN if role == TenantRole.TENANT_ADMIN else _OP_OPERATOR
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=sub, role=role
    )
    with mock:
        return client.post(
            f"/ui/connectors/{name}/test-connection",
            headers=_csrf_headers(csrf),
            data=data or {},
        )


def _states(body: str) -> list[str]:
    import re

    return re.findall(r'data-step-state="(\w+)"', body)


def _versions(version: int | None = 3, *, fault: str | None = None) -> Any:
    async def _fake(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        if fault is not None:
            return {
                "status": "error",
                "op_id": "vault.kv.versions",
                "result": None,
                "error": "failed",
                "extras": {"error_code": "connector_error", "exception_class": fault},
            }
        return {
            "status": "ok",
            "op_id": "vault.kv.versions",
            "result": {
                "current_version": version,
                "versions": {
                    str(version): {
                        "created_time": "2026-11-20T10:00:00Z",
                        "deletion_time": "",
                        "destroyed": False,
                    }
                },
            },
            "error": None,
            "extras": {},
        }

    return _fake


def _setup_ok() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithTestRead)
    _seed_op(_PING)
    _seed_target()


def test_all_three_steps_pass_and_the_read_is_audited() -> None:
    _setup_ok()
    response = _post()
    assert response.status_code == 200, response.text
    body = response.text
    assert _states(body) == ["ok", "ok", "ok"]
    assert "This connector needs no credential." in body
    assert "Detected tcprod 3.1." in body
    assert 'data-run-status="ok"' in body
    assert "sent" in body
    assert _PING in _audit_op_ids()
    stored = _load_target().fingerprint
    assert stored is not None
    assert stored["version"] == "3.1"


def test_step_one_sends_the_same_secret_ref_and_drops_kept_logins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_NeedsCredential)
    _seed_op(_PING)
    ref = f"tenants/{_TENANT_A}/tc-1"
    _seed_target(secret_ref=ref)
    before = _load_target()
    forget = AsyncMock()
    monkeypatch.setattr(_FORGET, forget)
    monkeypatch.setattr(_VERSIONS, _versions())
    monkeypatch.setattr(_VAULT_ID, AsyncMock(return_value="vault-1.x"))
    response = _post()
    assert response.status_code == 200, response.text
    assert _states(response.text) == ["ok", "ok", "ok"]
    assert f"secret/{ref}" in response.text
    assert "version 3" in response.text
    forget.assert_awaited()
    after = _load_target()
    assert after.secret_ref == ref
    assert after.connection_changed_at is not None
    assert before.connection_changed_at != after.connection_changed_at


def test_no_stored_credential_stops_at_step_one(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_NeedsCredential)
    _seed_op(_PING)
    _seed_target(secret_ref=f"tenants/{_TENANT_A}/tc-1")
    monkeypatch.setattr(_VERSIONS, _versions(fault="InvalidPath"))
    monkeypatch.setattr(_VAULT_ID, AsyncMock(return_value="vault-1.x"))
    response = _post()
    assert _states(response.text) == ["failed", "not_run", "not_run"]
    assert "No credential is stored at" in response.text
    assert _load_target().fingerprint is None


def test_target_without_a_secret_path_stops_at_step_one() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_NeedsCredential)
    _seed_target(secret_ref=None)
    response = _post()
    assert _states(response.text) == ["failed", "not_run", "not_run"]
    assert "has no secret path" in response.text


def test_secret_store_refusal_stops_at_step_one(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_NeedsCredential)
    _seed_target(secret_ref=f"tenants/{_TENANT_A}/tc-1")

    async def _forbidden(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "error",
            "result": None,
            "error": "vault said no: https://vault.example.test:8200",
            "extras": {"error_code": "connector_vault_forbidden"},
        }

    monkeypatch.setattr(_VERSIONS, _forbidden)
    monkeypatch.setattr(_VAULT_ID, AsyncMock(return_value="vault-1.x"))
    response = _post()
    assert _states(response.text) == ["failed", "not_run", "not_run"]
    assert "refused MEHO the read" in response.text
    assert "vault.example.test" not in response.text


def test_an_unreadable_secret_store_is_not_shown_as_no_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_NeedsCredential)
    _seed_target(secret_ref=f"tenants/{_TENANT_A}/tc-1")
    monkeypatch.setattr(_VERSIONS, _versions(fault="ConnectionError"))
    monkeypatch.setattr(_VAULT_ID, AsyncMock(return_value="vault-1.x"))
    response = _post()
    assert _states(response.text) == ["failed", "not_run", "not_run"]
    assert "could not read the details" in response.text
    assert "No credential is stored" not in response.text


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            TargetSecretNotFoundError(target_name="tc-1", secret_ref="tenants/x/tc-1"),
            "target_secret_not_found",
        ),
        (
            TargetSecretForbiddenError(target_name="tc-1", secret_ref="tenants/x/tc-1"),
            "connector_vault_forbidden",
        ),
        (TargetDestinationBlockedError("blocked-fixed-text"), "blocked-fixed-text"),
        (httpx.ConnectError("boom " + _PASSWORD), "could not reach the system"),
        (
            httpx.HTTPStatusError(
                "bad " + _PASSWORD,
                request=httpx.Request("GET", "https://h.example.test/"),
                response=httpx.Response(401),
            ),
            "refused the login",
        ),
        (
            RuntimeError("raw system text " + _PASSWORD),
            "The probe of the system failed.",
        ),
        (HTTPException(503, detail="vendor text " + _PASSWORD), "HTTP status 503"),
        (
            HTTPException(500, detail={"exception_class": "vendor " + _PASSWORD}),
            "The probe failed (HTTP status 500).",
        ),
    ],
)
def test_step_two_failures_say_why_and_stop(error: BaseException, expected: str) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    failing_cls = type("failing_cls", (_WithTestRead,), {"fingerprint_error": error})
    _register(failing_cls)
    _seed_op(_PING)
    _seed_target()
    with capture_logs() as logs:
        response = _post()
    assert response.status_code == 200, response.text
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert expected in response.text
    assert _PASSWORD not in response.text
    assert "vendor text" not in response.text
    # No log line holds the text of the system, the probe's own line included.
    assert logs
    assert not [e for e in logs if _PASSWORD in repr(e)]
    assert _PING not in _audit_op_ids()


class _ReadsSecret(_WithTestRead):
    """A probe that reads the target's secret; ``catches`` turns any error into "down"."""

    catches = False

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        try:
            await load_vault_secret_data(target, operator)
        except Exception as exc:
            if not self.catches:
                raise
            return unreachable_fingerprint(exc, vendor="Acme", product="tcprod", probe_method="t")
        return _fingerprint()


class _FailingStore:
    """A made-up credential store whose read fails with *error*."""

    def __init__(self, error: Exception) -> None:
        self._error = error

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        raise self._error


@pytest.mark.parametrize("catches", [False, True], ids=["lets_out", "catches"])
@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("made-up " + _PASSWORD),
        OSError("made-up " + _PASSWORD),
        ConnectionError("made-up " + _PASSWORD),
        ValueError("made-up " + _PASSWORD),
        RuntimeError("made-up " + _PASSWORD),
        httpx.ConnectError("made-up " + _PASSWORD),
        HTTPException(503, detail="made-up " + _PASSWORD),
    ],
    ids=lambda error: type(error).__name__,
)
def test_a_failed_secret_read_says_meho_could_not_read_the_secret(
    monkeypatch: pytest.MonkeyPatch, error: Exception, catches: bool
) -> None:
    """The card names MEHO's own secret read, never the system, for every error type."""
    monkeypatch.setitem(
        credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _FailingStore(error)
    )
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(type("_Reads", (_ReadsSecret,), {"catches": catches}))
    _seed_op(_PING)
    _seed_target(secret_ref="made-up:tenants/x/tc-1")
    response = _post()
    assert response.status_code == 200, response.text
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert "MEHO could not read the secret of the target" in response.text
    assert "could not reach the system" not in response.text
    assert "The probe of the system failed." not in response.text
    assert "HTTP status" not in response.text
    assert _PASSWORD not in response.text
    assert _PING not in _audit_op_ids()


@pytest.mark.parametrize("catches", [False, True], ids=["lets_out", "catches"])
@pytest.mark.parametrize(
    ("secret_ref", "expected"),
    [
        (None, "this target has no secret path"),
        ("no-such-kind:tenants/x/tc-1", "not in a form MEHO can read"),
        ("secret/data/tenants/x/tc-1", "not in a form MEHO can read"),
        ("gsm:example-project", "not in a form MEHO can read"),
        ("gsm:other-project/login", "list of allowed projects"),
    ],
    ids=["no_path", "unknown_kind", "vault_api_form", "gsm_no_secret_name", "gsm_not_allowed"],
)
def test_a_secret_read_that_never_called_the_store_says_so(
    monkeypatch: pytest.MonkeyPatch, secret_ref: str | None, expected: str, catches: bool
) -> None:
    """No secret path, or one in a wrong form: the card does not blame the secret store."""
    # The project is allowed, so only the missing secret name fails the Google path.
    monkeypatch.setenv("GSM_PARAM_ALLOWED_PROJECTS", "example-project")
    get_settings.cache_clear()
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(type("_Reads", (_ReadsSecret,), {"catches": catches}))
    _seed_op(_PING)
    _seed_target(secret_ref=secret_ref)
    response = _post()
    assert response.status_code == 200, response.text
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert expected in response.text
    assert "MEHO did not call the secret store." in response.text
    assert "from the secret store" not in response.text
    assert "Check that the secret store works" not in response.text
    assert _PING not in _audit_op_ids()


class _GoodStore:
    """A made-up credential store whose read works."""

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        return {"token": "made-up-token"}


class _ReadsASecondSecret(_ReadsSecret):
    """Reads the target's secret (it works), then a second secret of an unknown store kind."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        await load_vault_secret_data(target, operator)
        second = SimpleNamespace(name=target.name, host=target.host, secret_ref="no-such-kind:x")
        try:
            await load_vault_secret_data(second, operator)
        except Exception as exc:
            if not self.catches:
                raise
            return unreachable_fingerprint(exc, vendor="Acme", product="tcprod", probe_method="t")
        return _fingerprint()


@pytest.mark.parametrize("catches", [False, True], ids=["lets_out", "catches"])
def test_the_card_names_the_fault_of_the_read_that_failed(
    monkeypatch: pytest.MonkeyPatch, catches: bool
) -> None:
    """The target's secret is read; a second secret of an unknown kind fails: no store text."""
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _GoodStore())
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(type("_Reads", (_ReadsASecondSecret,), {"catches": catches}))
    _seed_op(_PING)
    _seed_target(secret_ref="made-up:tenants/x/tc-1")
    response = _post()
    assert response.status_code == 200, response.text
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert "not in a form MEHO can read" in response.text
    assert "MEHO did not call the secret store." in response.text
    assert "Check that the secret store works" not in response.text
    assert _PING not in _audit_op_ids()


class _FirstCaughtThenUnknownKind(_ReadsSecret):
    """Catches a store error of the target's secret, then lets out an unknown-kind read."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        try:
            await load_vault_secret_data(target, operator)
        except Exception:
            second = SimpleNamespace(name=target.name, host=target.host, secret_ref="nokind:x")
            await load_vault_secret_data(second, operator)
        return _fingerprint()


def test_the_card_shows_the_read_that_ended_the_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two failed reads with different causes: the card names the one that ended the probe."""
    monkeypatch.setitem(
        credential_backend.CREDENTIAL_BACKEND_REGISTRY,
        "made-up",
        _FailingStore(httpx.ConnectError("made-up store failure")),
    )
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_FirstCaughtThenUnknownKind)
    _seed_op(_PING)
    _seed_target(secret_ref="made-up:tenants/x/tc-1")
    response = _post()
    assert response.status_code == 200, response.text
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert "not in a form MEHO can read" in response.text
    assert "Check that the secret store works" not in response.text


@pytest.mark.parametrize("switch", [False, True], ids=["switch_off", "switch_on"])
def test_an_error_of_the_target_logs_no_system_text(
    monkeypatch: pytest.MonkeyPatch, switch: bool
) -> None:
    """The card: the system's text of an error is in no log record, in both states."""
    monkeypatch.setenv("TARGETS_PROBE_REASON", "true" if switch else "false")
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(type("failing_cls", (_WithTestRead,), {"fingerprint_error": system_text_error()}))
    _seed_op(_PING)
    _seed_target()
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    # The request log and the error handlers of ``main``, served as uvicorn serves it.
    app = client.app
    assert isinstance(app, FastAPI)
    app.add_exception_handler(StarletteHTTPException, web_http_exception_handler)
    app.add_exception_handler(Exception, web_server_error_handler)
    served = TestClient(as_uvicorn_serves(app), raise_server_exceptions=False)
    served.cookies = client.cookies
    with mock, marker_check(SYSTEM_TEXT) as hits:
        response = served.post(
            "/ui/connectors/tc-1/test-connection", headers=_csrf_headers(csrf), data={}
        )
    assert response.status_code == 200, response.text
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert SYSTEM_TEXT not in response.text
    assert _load_target().fingerprint is None  # The card stores no error of the target.
    assert not hits, [hit[:40] for hit in hits]


#: A made-up text that looks like a secret, in the list of a field-map error.
_SECRET_LIKE = "password=" + _PASSWORD


@pytest.mark.parametrize(
    ("missing", "expected"),
    [
        (
            ["host_login", _SECRET_LIKE],
            "The stored credential has no field named host_login, but",
        ),
        (
            [_SECRET_LIKE],
            "The stored credential lacks a field that the target's field map points to. "
            "Fix the field map or the credential, then test again.",
        ),
    ],
)
def test_a_field_map_error_shows_only_the_targets_own_field_names(
    monkeypatch: pytest.MonkeyPatch, missing: list[str], expected: str
) -> None:
    # Any connector can raise this kind of error with a list of its own.
    error = HTTPException(
        422,
        detail={"kind": "secret_field_map_source_missing", "missing_source_fields": missing},
    )
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(type("_MapError", (_WithTestRead,), {"fingerprint_error": error}))
    _seed_target(secret_field_map={"username": "host_login"})
    # The secret holds every field of the map; the connector's probe raises.
    monkeypatch.setattr("meho_backplane.api.v1.targets.check_secret_field_map_sources", AsyncMock())
    response = _post()
    assert _states(response.text) == ["ok", "failed", "not_run"]
    page = html.unescape(response.text)
    assert expected in page
    assert _PASSWORD not in page


@pytest.mark.parametrize(
    ("reason", "expected", "not_expected"),
    [
        (None, "could not reach the system", "refused the login"),
        ("connect_failed", "could not reach the system", "refused the login"),
        ("auth_failed", "refused the login", "Check the host"),
        ("tls_failed", "could not trust the certificate", "Check the host"),
        ("other", "The probe of the system failed.", "Check the host"),
    ],
)
def test_a_system_that_is_not_reachable_stops_at_step_two(
    reason: str | None, expected: str, not_expected: str
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    down = _fingerprint(reachable=False)
    if reason is not None:
        # The card reads the stored reason, never the stored error text.
        down = down.model_copy(
            update={"reason": reason, "extras": {"error": "SomeError: auth_failed"}}
        )
    _register(type("_Down", (_WithTestRead,), {"fingerprint_result": down}))
    _seed_target()
    response = _post()
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert expected in response.text
    assert not_expected not in response.text


class _GuardPassesOn(_WithTestRead):
    """A probe on the shared HTTP client that lets the guard's refusal out."""

    async def fingerprint(  # type: ignore[override]
        self, target: Any, operator: Any = None
    ) -> FingerprintResult:
        await self._http_client(target)
        return _fingerprint()


class _GuardReportsDown(_WithTestRead):
    """A probe on the shared HTTP client that reports "not reachable" on an HTTP error."""

    async def fingerprint(  # type: ignore[override]
        self, target: Any, operator: Any = None
    ) -> FingerprintResult:
        try:
            await self._http_client(target)
        except httpx.HTTPError as exc:
            return unreachable_fingerprint(exc, vendor="Acme", product="tcprod", probe_method="t")
        return _fingerprint()


@pytest.mark.parametrize("cls", [_GuardPassesOn, _GuardReportsDown])
def test_a_refused_address_shows_the_guards_text(
    monkeypatch: pytest.MonkeyPatch, cls: type[_Base]
) -> None:
    monkeypatch.delenv("MEHO_TARGET_SSRF_ALLOWLIST", raising=False)
    # Only the guard's name lookup is faked. The name points to the
    # loopback address, which the guard refuses.
    loopback = ipaddress.IPv4Address(socket.INADDR_LOOPBACK)
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda name: [loopback])
    host = "inside.example.test"
    with pytest.raises(TargetDestinationBlockedError) as refusal:
        assert_public_destination(host, 443)
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(cls)
    _seed_op(_PING)
    _seed_target(host=host)
    response = _post()
    assert _states(response.text) == ["ok", "failed", "not_run"]
    page = html.unescape(response.text)
    assert f"MEHO did not call the address. {refusal.value} Nothing was probed." in page
    assert "could not reach the system" not in page
    assert _PING not in _audit_op_ids()
    stored = _load_target().fingerprint
    if cls is _GuardPassesOn:
        # The connector lets the error out: the card stores nothing, as before.
        assert stored is None
    else:
        # The connector's own catch: its "not reachable" result is stored.
        assert stored is not None
        assert stored["reachable"] is False
        assert stored["reason"] == "address_refused"
        assert stored["refusal"] == str(refusal.value)
        assert stored["extras"]["error"] == "SsrfBlockedError: address_refused"


class _Postgres(PostgresConnector):
    """The real PostgreSQL connector and probe, registered for this test's product."""

    product = "tcprod"
    version = "3"
    impl_id = "tcprod-rest"
    supported_version_range = ">=3,<4"
    credential_ways = ()
    test_operation = _PING


class _Linux(LinuxSshConnector):
    """The real Linux SSH connector and probe, registered for this test's product."""

    product = "tcprod"
    version = "3"
    impl_id = "tcprod-rest"
    supported_version_range = ">=3,<4"
    credential_ways = ()
    test_operation = _PING


async def _ssh_secret(*_args: Any, **_kwargs: Any) -> dict[str, str]:
    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    return {"username": "u", "password": _PASSWORD, "known_hosts": f"[db.example.test]:443 {key}"}


@pytest.mark.parametrize("cls", [_Postgres, _Linux])
@pytest.mark.parametrize(
    ("answer", "error_class", "reason"),
    [
        (
            [ipaddress.IPv4Address(socket.INADDR_LOOPBACK)],
            "TargetDestinationBlockedError",
            "address_refused",
        ),
        ([], "DialHostUnresolvedError", "name_unresolved"),
    ],
)
def test_a_refused_address_of_an_own_client_kind_shows_the_rules_text(
    monkeypatch: pytest.MonkeyPatch,
    cls: type[Any],
    answer: list[Any],
    error_class: str,
    reason: str,
) -> None:
    """PostgreSQL and SSH: a refused address or a name with no address is never a refused login."""
    monkeypatch.delenv("MEHO_TARGET_SSRF_ALLOWLIST", raising=False)
    # The real connect-time refusal of a name with no address is on.
    monkeypatch.setattr(dial_guard, "_unresolved", _REAL_UNRESOLVED)
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda name: answer)
    monkeypatch.setattr(
        "meho_backplane.connectors.adapters.ssh.load_vault_secret_data", _ssh_secret
    )
    host = "db.example.test"
    with pytest.raises(TargetDestinationBlockedError) as refusal:
        dial_guard.screen_dial_addresses(host, 22, use_embedded_port=False)
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(product="tcprod", version="3", impl_id="tcprod-rest", cls=cls)
    _seed_op(_PING)
    _seed_target(host=host, secret_ref=f"tenants/{_TENANT_A}/tc-1" if cls is _Linux else None)
    page = html.unescape(_post().text)
    assert _states(page) == ["ok", "failed", "not_run"]
    assert f"MEHO did not call the address. {refusal.value} Nothing was probed." in page
    assert "refused the login" not in page
    assert "could not reach the system" not in page
    assert _PASSWORD not in page
    # The connector stores the rule's refusal as its own reason, never as a failed login.
    stored = _load_target().fingerprint
    assert stored is not None
    assert stored["extras"]["error"] == f"{error_class}: {reason}"
    assert stored["reason"] == reason
    assert stored["refusal"] == str(refusal.value)


@pytest.mark.parametrize("cls", [_GuardPassesOn, _GuardReportsDown])
def test_the_card_shows_the_probes_refusal_when_a_later_lookup_differs(
    monkeypatch: pytest.MonkeyPatch, cls: type[_Base]
) -> None:
    monkeypatch.delenv("MEHO_TARGET_SSRF_ALLOWLIST", raising=False)
    # The real connect-time refusal of a name with no address is on.
    monkeypatch.setattr(dial_guard, "_unresolved", _REAL_UNRESOLVED)
    loopback = ipaddress.IPv4Address(socket.INADDR_LOOPBACK)
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda name: [loopback])
    with pytest.raises(TargetDestinationBlockedError) as refusal:
        assert_public_destination("inside.example.test", 443)
    answers: list[list[Any]] = [[loopback]]
    # The first lookup (the probe's) points to the loopback address. Every
    # later lookup gives no address, which the connect-time check refuses
    # with another text.
    monkeypatch.setattr(
        "meho_backplane.targets.ssrf_guard._resolve_addrs",
        lambda name: answers.pop() if answers else [],
    )
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(cls)
    _seed_op(_PING)
    _seed_target(host="inside.example.test")
    page = html.unescape(_post().text)
    assert not answers
    assert _states(page) == ["ok", "failed", "not_run"]
    assert f"MEHO did not call the address. {refusal.value} Nothing was probed." in page
    assert "does not resolve" not in page
    assert "could not reach the system" not in page
    assert _PING not in _audit_op_ids()


@pytest.mark.parametrize(
    "failure",
    [
        {"fingerprint_error": httpx.ConnectError("made-up connect failure")},
        {
            "fingerprint_result": _fingerprint(reachable=False).model_copy(
                update={"reason": "connect_failed", "extras": {"error": "OSError: connect_failed"}}
            )
        },
    ],
)
def test_a_probe_that_failed_for_another_reason_keeps_its_own_text(
    monkeypatch: pytest.MonkeyPatch, failure: dict[str, Any]
) -> None:
    monkeypatch.delenv("MEHO_TARGET_SSRF_ALLOWLIST", raising=False)
    # The probe fails without the guard. A lookup after it would point the
    # name to the loopback address, which the guard refuses.
    loopback = ipaddress.IPv4Address(socket.INADDR_LOOPBACK)
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda name: [loopback])
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(type("_Fails", (_WithTestRead,), failure))
    _seed_op(_PING)
    _seed_target(host="inside.example.test")
    page = html.unescape(_post().text)
    assert _states(page) == ["ok", "failed", "not_run"]
    assert "MEHO could not reach the system at this address." in page
    assert "MEHO did not call the address" not in page


class _SendsRequestPassesOn(_WithTestRead):
    """A probe that sends a request on the shared HTTP client and lets its error out."""

    async def fingerprint(  # type: ignore[override]
        self, target: Any, operator: Any = None
    ) -> FingerprintResult:
        client = await self._http_client(target)
        await client.get("/")
        return _fingerprint()


class _SendsRequestReportsDown(_WithTestRead):
    """A probe that sends a request on the shared HTTP client and reports "not reachable"."""

    async def fingerprint(  # type: ignore[override]
        self, target: Any, operator: Any = None
    ) -> FingerprintResult:
        try:
            client = await self._http_client(target)
            await client.get("/")
        except httpx.HTTPError as exc:
            return unreachable_fingerprint(exc, vendor="Acme", product="tcprod", probe_method="t")
        return _fingerprint()


@pytest.mark.parametrize("cls", [_SendsRequestPassesOn, _SendsRequestReportsDown])
def test_a_host_name_that_does_not_resolve_says_so(
    monkeypatch: pytest.MonkeyPatch, cls: type[_Base]
) -> None:
    monkeypatch.delenv("MEHO_TARGET_SSRF_ALLOWLIST", raising=False)
    # The name has no address. The connect-time check refuses it, as in a
    # real install; the suite turns that refusal off, so it is turned back on.
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda name: [])
    monkeypatch.setattr(dial_guard, "_unresolved", _REAL_UNRESOLVED)
    host = "typo.example.test"
    with pytest.raises(dial_guard.DialHostUnresolvedError) as refusal:
        dial_guard.screen_dial_addresses(host, 443)
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(cls)
    _seed_op(_PING)
    _seed_target(host=host)
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    # The probe's request goes to the real transport, whose connect-time check refuses it.
    mock.route(host=host).pass_through()
    with mock:
        response = client.post("/ui/connectors/tc-1/test-connection", headers=_csrf_headers(csrf))
    page = html.unescape(response.text)
    assert _states(page) == ["ok", "failed", "not_run"]
    assert f"MEHO did not call the address. {refusal.value} Nothing was probed." in page
    assert "does not resolve" in page
    assert "fix the DNS record or use an IP address" in page
    assert _PING not in _audit_op_ids()


class _MovesHost(_WithTestRead):
    """A probe during which another login changes the target's host."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        async with get_sessionmaker()() as session, session.begin():
            stored = await session.get(TargetORM, target.id)
            assert stored is not None
            stored.host = "other-host.example.test"
        return _fingerprint()


def test_a_host_change_during_the_probe_asks_to_probe_again() -> None:
    """The probe's answer is for the old host: nothing is stored, and the card says why."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_MovesHost)
    _seed_target()
    response = _post()
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert "The target changed while MEHO probed it. Nothing was stored. Probe it again." in (
        response.text
    )
    assert "More than one connector" not in response.text
    assert _load_target().fingerprint is None


def test_no_connector_for_the_product_stops_at_step_two(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(product="noprod", secret_ref=f"tenants/{_TENANT_A}/tc-1")
    monkeypatch.setattr(_VERSIONS, _versions())
    monkeypatch.setattr(_VAULT_ID, AsyncMock(return_value="vault-1.x"))
    response = _post()
    assert _states(response.text) == ["ok", "failed", "not_run"]
    assert "noprod" in response.text


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("connector_auth_failed", "refused the login"),
        ("connector_timeout", "did not answer in time"),
        ("awaiting_approval", "This read waits for approval, so it did not run."),
        ("something_new", "error code something_new"),
    ],
)
def test_step_three_failure_says_why(
    monkeypatch: pytest.MonkeyPatch, code: str, expected: str
) -> None:
    _setup_ok()

    async def _fail(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "error",
            "result": None,
            "error": "raw text of the system " + _PASSWORD,
            "extras": {"error_code": code},
        }

    monkeypatch.setattr(_READ, _fail)
    response = _post()
    assert _states(response.text) == ["ok", "ok", "failed"]
    assert expected in response.text
    assert _PASSWORD not in response.text


def test_step_three_runs_the_declared_read_on_this_target(monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_ok()
    seen: list[dict[str, Any]] = []

    async def _ok(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        seen.append(arguments)
        return {"status": "ok", "result": {"rows": 2}, "error": None, "extras": {}}

    monkeypatch.setattr(_READ, _ok)
    response = _post(data={"op_id": _LIST})
    assert _states(response.text) == ["ok", "ok", "ok"]
    # The connector names its test read: a posted op id changes nothing.
    assert seen == [
        {"connector_id": "tcprod-rest-3", "op_id": _PING, "target": "tc-1", "params": {}}
    ]


def test_a_connector_without_a_test_read_offers_safe_reads_with_no_input() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    _seed_op(_PING)
    _seed_op(_LIST)
    _seed_op(
        "GET:/needs/{id}",
        schema={"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}},
    )
    _seed_op("GET:/caution", safety_level="caution")
    _seed_op("GET:/approval", requires_approval=True)
    _seed_op("GET:/off", is_enabled=False)
    _seed_target()
    response = _post()
    body = response.text
    assert _states(body) == ["ok", "ok", "not_run"]
    assert f'value="{_PING}"' in body
    assert f'value="{_LIST}"' in body
    for hidden in ("GET:/needs", "GET:/caution", "GET:/approval", "GET:/off"):
        assert hidden not in body


def test_picking_a_listed_read_runs_it_and_an_unlisted_one_does_not() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    _seed_op(_LIST)
    _seed_op("GET:/caution", safety_level="caution")
    _seed_target()
    picked = _post(data={"op_id": _LIST})
    assert _states(picked.text) == ["ok", "ok", "ok"]
    assert 'data-run-status="ok"' in picked.text
    assert _LIST in _audit_op_ids()
    refused = _post(data={"op_id": "GET:/caution"})
    assert _states(refused.text) == ["ok", "ok", "not_run"]
    assert "GET:/caution" not in _audit_op_ids()


def test_a_connector_with_no_read_to_test_with_says_so() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    _seed_target()
    response = _post()
    assert _states(response.text) == ["ok", "ok", "not_run"]
    assert "no read to test with" in response.text
    assert "Steps 1 and 2 still count." in response.text
    assert _load_target().fingerprint is not None


@pytest.mark.parametrize("role", [TenantRole.OPERATOR, TenantRole.READ_ONLY])
def test_below_admin_gets_403_and_nothing_runs(role: TenantRole) -> None:
    _setup_ok()
    response = _post(role=role)
    assert response.status_code == 403
    assert _load_target().fingerprint is None
    assert _PING not in _audit_op_ids()


def test_unknown_target_is_404() -> None:
    _setup_ok()
    assert _post(name="nope").status_code == 404


def test_only_an_admin_sees_the_button_on_the_target_page() -> None:
    _setup_ok()
    seen = {}
    for role, sub in ((TenantRole.TENANT_ADMIN, _OP_ADMIN), (TenantRole.OPERATOR, _OP_OPERATOR)):
        client, mock, _csrf = _client_with_role_and_csrf(
            tenant_id=_TENANT_A, operator_sub=sub, role=role
        )
        with mock:
            response = client.get("/ui/connectors/tc-1")
        assert response.status_code == 200, response.text
        seen[role] = "/ui/connectors/tc-1/test-connection" in response.text
    assert seen == {TenantRole.TENANT_ADMIN: True, TenantRole.OPERATOR: False}


def _long_history(current: int = 40) -> Any:
    async def _fake(operator: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "ok",
            "op_id": "vault.kv.versions",
            "result": {"current_version": current, "result_record": "document"},
            "handle": {"handle_id": str(uuid.uuid4())},
            "error": None,
            "extras": {},
        }

    return _fake


def _credential_setup(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_NeedsCredential)
    _seed_op(_PING)
    _seed_target(secret_ref=f"tenants/{_TENANT_A}/tc-1")
    monkeypatch.setattr(_VAULT_ID, AsyncMock(return_value="vault-1.x"))


def test_a_long_version_history_is_read_from_the_stored_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _credential_setup(monkeypatch)
    monkeypatch.setattr(_VERSIONS, _long_history(40))
    asked: list[str] = []

    async def _read(operator: Any, handle_id: Any, spec: Any, **_: Any) -> dict[str, Any]:
        asked.append(spec.path)
        return {"value": {"created_time": "2026-11-20T10:00:00Z", "deletion_time": ""}}

    monkeypatch.setattr(_HANDLE_READ, _read)
    response = _post()
    assert _states(response.text) == ["ok", "ok", "ok"]
    assert "version 40" in response.text
    assert asked == ["/versions/40"]


def test_a_stored_result_that_cannot_be_read_is_not_shown_as_no_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _credential_setup(monkeypatch)
    monkeypatch.setattr(_VERSIONS, _long_history(40))

    async def _gone(operator: Any, handle_id: Any, spec: Any, **_: Any) -> dict[str, Any]:
        raise ResultHandleNotFoundError(handle_id)

    monkeypatch.setattr(_HANDLE_READ, _gone)
    response = _post()
    assert _states(response.text) == ["failed", "not_run", "not_run"]
    assert "could not read the details" in response.text
    assert "No credential is stored" not in response.text


def test_step_one_sends_the_secret_path_stored_when_the_row_is_locked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _credential_setup(monkeypatch)
    monkeypatch.setattr(_VERSIONS, _versions())
    monkeypatch.setattr(_FORGET, AsyncMock())
    new_ref = f"tenants/{_TENANT_A}/tc-1-new"
    from meho_backplane.ui.routes.connectors import connection_router

    real_resolve = connection_router.resolve_target

    async def _resolve_then_change(session: Any, tenant_id: Any, name: str) -> Any:
        found = await real_resolve(session, tenant_id, name)
        # Another admin saves a new secret path after the route read the row.
        async with get_sessionmaker()() as other, other.begin():
            await other.execute(
                update(TargetORM).where(TargetORM.id == found.id).values(secret_ref=new_ref)
            )
        return found

    monkeypatch.setattr(_ROUTER_RESOLVE, _resolve_then_change)
    response = _post()
    assert response.status_code == 200, response.text
    assert _load_target().secret_ref == new_ref


def test_a_test_read_the_tenant_raised_above_safe_does_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup_ok()
    _seed_op(_LIST)
    _add(
        OperationPolicyOverride(
            tenant_id=_TENANT_A, safety_level="caution", set_by_sub="admin", **_op_key(_PING)
        )
    )
    ran = AsyncMock()
    monkeypatch.setattr(_READ, ran)
    response = _post()
    assert _states(response.text) == ["ok", "ok", "not_run"]
    ran.assert_not_awaited()
    # The picker offers the other read, not the raised one.
    assert f'value="{_LIST}"' in response.text
    assert f'value="{_PING}"' not in response.text
    picked = _post(data={"op_id": _PING})
    assert _states(picked.text) == ["ok", "ok", "not_run"]
    ran.assert_not_awaited()


def test_the_picker_leaves_out_reads_the_tenant_turned_off() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    _seed_op(_LIST)
    _seed_op(_PING)
    _add(
        TenantOperationSetting(
            tenant_id=_TENANT_A,
            enabled=False,
            set_by_sub="admin",
            set_at=datetime.now(UTC),
            **_op_key(_PING),
        )
    )
    _seed_target()
    response = _post()
    assert f'value="{_LIST}"' in response.text
    assert f'value="{_PING}"' not in response.text


def test_the_picker_uses_the_tenants_own_copy_of_the_connector() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    _seed_op(_LIST)
    _seed_op(_LIST, tenant_id=_TENANT_A, is_enabled=False)
    _seed_target()
    response = _post()
    assert f'value="{_LIST}"' not in response.text
    assert "no read to test with" in response.text


def test_a_left_out_test_read_offers_the_picker(monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_ok()
    _seed_op(_LIST)
    left_out = _left_out.LeftOutOp("tcprod", "3", "tcprod-rest", _PING, None)
    monkeypatch.setattr(_left_out, "_LEFT_OUT", frozenset({left_out}))
    ran = AsyncMock()
    monkeypatch.setattr(_READ, ran)
    response = _post()
    assert _states(response.text) == ["ok", "ok", "not_run"]
    assert f'value="{_LIST}"' in response.text
    ran.assert_not_awaited()


def test_the_picker_reads_past_the_first_batch() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    needs_input = {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}
    _add(*[_op_row(f"GET:/a{i:04d}/{{id}}", schema=needs_input) for i in range(501)])
    _seed_op("GET:/zz")
    _seed_target()
    response = _post()
    assert 'value="GET:/zz"' in response.text


def test_a_long_op_id_that_the_picker_lists_can_be_run() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    long_id = "GET:/" + "x" * 400
    too_long = "GET:/" + "y" * 600
    _seed_op(long_id)
    _seed_op(too_long)
    _seed_target()
    listed = _post()
    assert f'value="{long_id}"' in listed.text
    assert too_long not in listed.text
    picked = _post(data={"op_id": long_id})
    assert picked.status_code == 200, picked.text
    assert _states(picked.text) == ["ok", "ok", "ok"]


#: A made-up write that its connector marks ``safe``: no approval, no input.
_ROTATE = "GET:/rotate"


class _WriteAsTestRead(_Base):
    test_operation = _ROTATE


def _mark_safe_write(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(op_classes, "_SAFE_WRITES", op_classes._SAFE_WRITES | {_ROTATE})


def test_the_picker_never_lists_or_runs_a_write(monkeypatch: pytest.MonkeyPatch) -> None:
    _mark_safe_write(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    _seed_op(_LIST)
    _seed_op(_ROTATE)
    post_row = _op_row("POST:/reset")
    post_row.method = "POST"
    _add(post_row)
    _seed_target()
    listed = _post()
    assert f'value="{_LIST}"' in listed.text
    assert f'value="{_ROTATE}"' not in listed.text
    assert 'value="POST:/reset"' not in listed.text
    refused = _post(data={"op_id": _ROTATE})
    assert _states(refused.text) == ["ok", "ok", "not_run"]
    assert _ROTATE not in _audit_op_ids()


def test_a_declared_test_read_that_is_a_write_does_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mark_safe_write(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WriteAsTestRead)
    _seed_op(_ROTATE)
    _seed_target()
    alone = _post()
    assert _states(alone.text) == ["ok", "ok", "not_run"]
    assert "no read to test with" in alone.text
    assert _ROTATE not in _audit_op_ids()
    # With a plain read in the catalog, the page offers that read instead.
    _seed_op(_LIST)
    offered = _post()
    assert f'value="{_LIST}"' in offered.text
    assert f'value="{_ROTATE}"' not in offered.text
    assert _ROTATE not in _audit_op_ids()


#: A made-up ``GET`` at ``safe`` whose stored row declares a change.
_DECLARED_CHANGE = "GET:/declared-change"


def test_the_picker_never_lists_or_runs_a_read_that_declares_a_change() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    _seed_op(_LIST)
    declared_change = _op_row(_DECLARED_CHANGE)
    declared_change.effect = "change"
    _add(declared_change)
    _seed_target()
    listed = _post()
    assert f'value="{_LIST}"' in listed.text
    assert f'value="{_DECLARED_CHANGE}"' not in listed.text
    refused = _post(data={"op_id": _DECLARED_CHANGE})
    assert _states(refused.text) == ["ok", "ok", "not_run"]
    assert _DECLARED_CHANGE not in _audit_op_ids()


def _approval_off(*op_ids: str) -> None:
    _add(
        *[
            OperationPolicyOverride(
                tenant_id=_TENANT_A, requires_approval=False, set_by_sub="admin", **_op_key(op_id)
            )
            for op_id in op_ids
        ]
    )


def test_a_read_whose_approval_the_tenant_turned_off_is_listed_and_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mark_safe_write(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WithoutTestRead)
    # Each row is stored with approval on, and the tenant's policy turns it off.
    _seed_op(_PING, requires_approval=True)
    _seed_op(_ROTATE, requires_approval=True)
    post_row = _op_row("POST:/reset", requires_approval=True)
    post_row.method = "POST"
    _add(post_row)
    _approval_off(_PING, _ROTATE, "POST:/reset")
    _seed_target()
    listed = _post()
    assert f'value="{_PING}"' in listed.text
    assert f'value="{_ROTATE}"' not in listed.text
    assert 'value="POST:/reset"' not in listed.text
    picked = _post(data={"op_id": _PING})
    assert _states(picked.text) == ["ok", "ok", "ok"]
    assert _PING in _audit_op_ids()


def test_a_change_whose_approval_the_tenant_turned_off_still_does_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Turning approval off never lowers the risk level, so a change stays out.
    _seed_tenant(_TENANT_A, "tenant-a")
    _register(_WriteAsTestRead)
    _seed_op(_ROTATE, safety_level="caution", requires_approval=True)
    _approval_off(_ROTATE)
    _seed_target()
    ran = AsyncMock()
    monkeypatch.setattr(_READ, ran)
    alone = _post()
    assert _states(alone.text) == ["ok", "ok", "not_run"]
    assert "no read to test with" in alone.text
    picked = _post(data={"op_id": _ROTATE})
    assert _states(picked.text) == ["ok", "ok", "not_run"]
    ran.assert_not_awaited()
