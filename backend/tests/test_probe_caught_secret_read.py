# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A failed read of the target's secret keeps the stored probe result.

Also for a connector that catches every error of its own ``fingerprint`` and
returns "not reachable", like the connector template did. The cases go
through the real probe path: the REST probe and the ``targets.probe``
operation, with the real secret read and a made-up credential store that
fails.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import hvac.exceptions
import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select
from starlette.exceptions import HTTPException as StarletteHTTPException
from structlog.testing import capture_logs

from meho_backplane.api.v1 import targets as targets_api
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors._shared import credential_backend
from meho_backplane.connectors._shared.credential_backend import (
    SecretReadFailure,
    note_secret_read_failure,
    note_secret_read_success,
    watch_secret_reads,
)
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.vault_creds import load_vault_secret_data
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.probe import (
    TARGETS_PROBE_OP_ID,
    register_targets_probe_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.secret_field_map import check_secret_field_map_sources

from ._log_marker import marker_check
from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._targets_helpers import _insert_target

_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)
#: A good record stored before each probe.
_GOOD: dict[str, Any] = {
    "vendor": "example",
    "product": "example",
    "version": "1.0.0",
    "build": None,
    "edition": None,
    "reachable": True,
    "probed_at": "2026-12-01T00:00:00Z",
    "probe_method": "an earlier probe",
    "extras": {},
}
#: The six common error classes of a failed secret read.
_READ_ERRORS = [
    pytest.param(TimeoutError("made-up store timeout"), id="timeout"),
    pytest.param(OSError("made-up store failure"), id="oserror"),
    pytest.param(ConnectionError("made-up store failure"), id="connectionerror"),
    pytest.param(ValueError("made-up store failure"), id="valueerror"),
    pytest.param(RuntimeError("made-up store failure"), id="runtimeerror"),
    pytest.param(httpx.ConnectError("made-up store failure"), id="httpx-connect"),
]
#: A made-up password in the text of a store error.
_PASSWORD = "made-up-password-4d2"
#: The message of a secret read error that the connector caught.
_FIXED = "MEHO could not read the secret of the target from the secret store."


class _Store:
    """A made-up credential store: a login, or an error at the read step."""

    def __init__(self, error: Exception | None) -> None:
        self._error = error

    async def load_secret_data(
        self, secret_ref: str, operator: Any, *, target_name: str, mount: str
    ) -> dict[str, object]:
        if self._error is not None:
            raise self._error
        return {"token": "made-up-token"}


class _CatchesEverything(Connector):
    """Reads the secret and calls the system; any error is "not reachable"."""

    product = "caughtprod"
    version = "1"
    impl_id = "caughtprod-test"
    #: What the made-up system does when it is called.
    system_error: Exception | None = httpx.ConnectError("made-up system failure")
    #: Return "reachable" even when the secret read failed.
    reachable_without_secret = False
    calls = 0

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        probed_at = datetime.now(UTC)
        try:
            assert operator is not None
            await load_vault_secret_data(target, operator)
            type(self).calls += 1
            if self.system_error is not None:
                raise self.system_error
        except Exception as exc:
            reachable = self.reachable_without_secret
            return FingerprintResult(
                vendor="example",
                product="caughtprod",
                version="2.0" if reachable else None,
                reachable=reachable,
                probed_at=probed_at,
                probe_method="made-up read",
                extras={} if reachable else {"error": type(exc).__name__},
            )
        return FingerprintResult(
            vendor="example",
            product="caughtprod",
            version="2.0",
            reachable=True,
            probed_at=probed_at,
            probe_method="made-up read",
        )

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("TARGETS_PROBE_REASON", raising=False)
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (_CatchesEverything, None, None),
    )
    monkeypatch.setattr(targets_api, "check_secret_field_map_sources", AsyncMock())
    _CatchesEverything.calls = 0
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest_asyncio.fixture(autouse=True)
async def _registered_op(_settings_env: None) -> AsyncIterator[None]:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_probe_operation(embedding_service=service)
    yield


def _use_store(monkeypatch: pytest.MonkeyPatch, error: Exception | None) -> None:
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _Store(error))


async def _target(name: str) -> None:
    await _insert_target(
        tenant_id=_TENANT_ID,
        name=name,
        product="caughtprod",
        host="up.test",
        secret_ref="made-up:tenants/x/t",
        fingerprint=dict(_GOOD),
    )


async def _stored(name: str) -> dict[str, Any] | None:
    async with get_sessionmaker()() as session:
        row = (await session.execute(select(TargetORM).where(TargetORM.name == name))).scalar_one()
    return row.fingerprint


async def _rest(name: str) -> tuple[int, Any]:
    operator = Operator(
        sub="caught-secret-read",
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )
    try:
        async with get_sessionmaker()() as session, session.begin():
            with bound_target_view(WHOLE_TENANT):
                answer = await targets_api.probe_target(name, operator=operator, session=session)
    except HTTPException as exc:
        return exc.status_code, exc.detail
    return 200, answer.model_dump(mode="json")


async def _operation(name: str) -> dict[str, Any]:
    operator = Operator(
        sub="caught-secret-read-agent",
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
        # ``targets.probe`` is ``caution``: a person in the web console runs it at once.
        web_session=True,
    )
    return await call_operation(
        operator,
        {
            "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
            "op_id": TARGETS_PROBE_OP_ID,
            "params": {"name": name},
        },
    )


@pytest.mark.parametrize("switch", ["", "true"], ids=["switch-off", "switch-on"])
@pytest.mark.parametrize("error", _READ_ERRORS)
async def test_a_caught_secret_read_error_keeps_the_stored_result(
    monkeypatch: pytest.MonkeyPatch, error: Exception, switch: str
) -> None:
    monkeypatch.setenv("TARGETS_PROBE_REASON", switch)
    _use_store(monkeypatch, error)
    await _target("rest-t")
    await _target("op-t")

    status, detail = await _rest("rest-t")
    answer = await _operation("op-t")

    # The error of the secret read, as for a connector that lets it out.
    assert status == 500
    assert detail["error"] == "fingerprint_failed"
    assert detail["exception_class"] == type(error).__name__
    assert answer["status"] == "error"
    assert "fingerprint_failed" in answer["extras"]["exception_message"]
    assert type(error).__name__ in answer["extras"]["exception_message"]
    # The system was never called, and the good result stays.
    assert _CatchesEverything.calls == 0
    assert await _stored("rest-t") == _GOOD
    assert await _stored("op-t") == _GOOD


@pytest.mark.parametrize("switch", ["", "true"], ids=["switch-off", "switch-on"])
async def test_a_caught_error_of_the_system_is_still_stored(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    # No change for a failure of the system: the connector's own result is stored.
    monkeypatch.setenv("TARGETS_PROBE_REASON", switch)
    _use_store(monkeypatch, None)
    await _target("rest-t")
    await _target("op-t")

    status, body = await _rest("rest-t")
    answer = await _operation("op-t")

    assert status == 200
    assert body["reachable"] is False
    assert answer["status"] == "ok"
    assert answer["result"]["reachable"] is False
    assert _CatchesEverything.calls == 2
    for name in ("rest-t", "op-t"):
        stored = await _stored(name)
        assert stored is not None
        assert stored["reachable"] is False
        assert stored["probe_method"] == "made-up read"


async def test_a_reachable_result_after_a_failed_secret_read_is_stored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The system answered, so its result is a fact about the target.
    monkeypatch.setattr(_CatchesEverything, "reachable_without_secret", True)
    _use_store(monkeypatch, TimeoutError("made-up store timeout"))
    await _target("rest-t")

    status, body = await _rest("rest-t")

    assert status == 200
    assert body["reachable"] is True
    stored = await _stored("rest-t")
    assert stored is not None
    assert stored["version"] == "2.0"


class _MarksTheCatch(_CatchesEverything):
    """Catches the error with a catch marked ``released_as_error``."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        try:
            await load_vault_secret_data(target, operator)
        except Exception as exc:
            return unreachable_fingerprint(
                exc,
                vendor="example",
                product="caughtprod",
                probe_method="made-up read",
                released_as_error=True,
            )
        return await super().fingerprint(target, operator)


@pytest.mark.parametrize("switch", ["", "true"], ids=["switch-off", "switch-on"])
@pytest.mark.parametrize("kind", [_CatchesEverything, _MarksTheCatch], ids=["catch", "marked"])
async def test_a_caught_secret_read_error_answers_a_fixed_text(
    monkeypatch: pytest.MonkeyPatch, kind: type[Connector], switch: str
) -> None:
    # No text of the store's error reaches an answer or a log line: it can hold
    # a secret. Only the kind of the error and a fixed message.
    monkeypatch.setenv("TARGETS_PROBE_REASON", switch)
    monkeypatch.setattr(
        targets_api, "resolve_connector_or_label", lambda t, for_probe=False: (kind, None, None)
    )
    _use_store(monkeypatch, ValueError(f"made-up store answer: {_PASSWORD}"))
    await _target("rest-t")
    await _target("op-t")

    with marker_check(_PASSWORD) as hits:
        status, detail = await _rest("rest-t")
        answer = await _operation("op-t")

    assert status == 500
    assert detail["exception_class"] == "ValueError"
    assert detail["exception_message"] == _FIXED
    assert answer["status"] == "error"
    assert _PASSWORD not in str(detail)
    assert _PASSWORD not in str(answer)
    assert not hits, [hit[:40] for hit in hits]
    assert await _stored("rest-t") == _GOOD
    assert await _stored("op-t") == _GOOD


class _FirstReadFails:
    """A made-up store whose first read fails; the next reads work."""

    def __init__(self) -> None:
        self.reads = 0

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        self.reads += 1
        if self.reads == 1:
            raise httpx.ConnectError("made-up store failure")
        return {"token": "made-up-token"}


class _RetriesTheRead(_CatchesEverything):
    """Reads the secret again after a failed read, then the system refuses the login."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        try:
            try:
                await load_vault_secret_data(target, operator)
            except httpx.ConnectError:
                await load_vault_secret_data(target, operator)
            request = httpx.Request("GET", "https://up.test/api")
            response = httpx.Response(401, request=request)
            raise httpx.HTTPStatusError("made-up 401", request=request, response=response)
        except Exception as exc:
            return unreachable_fingerprint(
                exc, vendor="example", product="caughtprod", probe_method="made-up read"
            )


@pytest.mark.parametrize("switch", ["", "true"], ids=["switch-off", "switch-on"])
async def test_a_read_that_a_retry_repaired_does_not_hide_the_target_answer(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    # The first read fails, the retry works, then the system answers 401: the
    # 401 is the result, and it is stored and answered.
    monkeypatch.setenv("TARGETS_PROBE_REASON", switch)
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (_RetriesTheRead, None, None),
    )
    monkeypatch.setitem(
        credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _FirstReadFails()
    )
    await _target("rest-t")

    status, body = await _rest("rest-t")

    assert status == 200
    assert body["reachable"] is False
    assert body["extras"]["error"].startswith("HTTPStatusError")
    stored = await _stored("rest-t")
    assert stored is not None
    assert stored["reachable"] is False
    assert stored["probe_method"] == "made-up read"
    assert stored["reason"] == "auth_failed"


class _LetsTheReadOut(_CatchesEverything):
    """Reads the secret and lets any error of the read out."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        await load_vault_secret_data(target, operator)
        raise AssertionError("the made-up store fails every read")


@pytest.mark.parametrize(
    "error_type", [HTTPException, StarletteHTTPException], ids=["fastapi", "starlette"]
)
@pytest.mark.parametrize("catches", [False, True], ids=["lets_out", "catches"])
async def test_a_store_error_raised_as_an_http_error_keeps_its_status(
    monkeypatch: pytest.MonkeyPatch, error_type: type[StarletteHTTPException], catches: bool
) -> None:
    # Either HTTP error type, caught or let out: the store's status and the
    # fixed message. The store's text is in no field and no log line.
    connector = _CatchesEverything if catches else _LetsTheReadOut
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (connector, None, None),
    )
    _use_store(monkeypatch, error_type(503, detail=f"made-up store answer: {_PASSWORD}"))
    await _target("rest-t")
    await _target("op-t")

    with marker_check(_PASSWORD) as hits:
        status, detail = await _rest("rest-t")
        answer = await _operation("op-t")

    assert status == 503
    assert detail == _FIXED
    assert answer["status"] == "error"
    # The operation error keeps the store's status.
    assert f"503: {_FIXED}" in str(answer)
    assert _PASSWORD not in str(answer)
    assert not hits, [hit[:40] for hit in hits]
    assert await _stored("rest-t") == _GOOD
    assert await _stored("op-t") == _GOOD


@pytest.mark.parametrize("catches", [False, True], ids=["lets_out", "catches"])
async def test_a_store_error_with_no_status_answers_without_its_text(
    monkeypatch: pytest.MonkeyPatch, catches: bool
) -> None:
    # Any error class of the store: MEHO's usual answer for a failed secret
    # read, with the error's class and the fixed message, never its text.
    connector = _CatchesEverything if catches else _LetsTheReadOut
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (connector, None, None),
    )
    _use_store(monkeypatch, ValueError(f"made-up store failure {_PASSWORD}"))
    await _target("rest-t")
    await _target("op-t")

    with marker_check(_PASSWORD) as hits:
        status, detail = await _rest("rest-t")
        answer = await _operation("op-t")

    assert status == 500
    assert detail["error"] == "fingerprint_failed"
    assert detail["exception_class"] == "ValueError"
    assert detail["exception_message"] == _FIXED
    assert answer["status"] == "error"
    assert _FIXED in str(answer)
    assert _PASSWORD not in str(detail)
    assert _PASSWORD not in str(answer)
    assert not hits, [hit[:40] for hit in hits]
    assert await _stored("rest-t") == _GOOD


@pytest.mark.parametrize(
    ("error", "expected_status"),
    [
        (HTTPException(503, detail=f"made-up store answer: {_PASSWORD}"), 503),
        (ValueError(f"made-up store failure {_PASSWORD}"), 500),
    ],
    ids=["http-503", "valueerror"],
)
async def test_the_field_map_read_answers_from_the_record(
    monkeypatch: pytest.MonkeyPatch, error: Exception, expected_status: int
) -> None:
    # The real field map check reads the secret first, under the probe's watch.
    monkeypatch.setattr(
        targets_api, "check_secret_field_map_sources", check_secret_field_map_sources
    )
    _use_store(monkeypatch, error)
    await _insert_target(
        tenant_id=_TENANT_ID,
        name="rest-t",
        product="caughtprod",
        host="up.test",
        secret_ref="made-up:tenants/x/t",
        secret_field_map={"username": "user"},
        fingerprint=dict(_GOOD),
    )

    with marker_check(_PASSWORD) as hits:
        status, detail = await _rest("rest-t")

    assert status == expected_status
    assert _FIXED in str(detail)
    assert _PASSWORD not in str(detail)
    assert not hits, [hit[:40] for hit in hits]
    assert _CatchesEverything.calls == 0
    assert await _stored("rest-t") == _GOOD


async def test_a_retry_of_a_google_secret_in_its_other_form_repairs_the_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Without a version, a Google secret is read at version latest: one place.
    monkeypatch.setenv("GSM_PARAM_ALLOWED_PROJECTS", "example-project")
    get_settings.cache_clear()
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "gsm", _FirstReadFails())
    operator = Operator(
        sub="caught-secret-read",
        name=None,
        email=None,
        raw_jwt="",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )
    short = SimpleNamespace(name="t", host="up.test", secret_ref="gsm:example-project/login")
    long_ref = "gsm:example-project/login/versions/latest#password"
    full = SimpleNamespace(name="t", host="up.test", secret_ref=long_ref)
    with watch_secret_reads() as failures:
        with pytest.raises(httpx.ConnectError):
            await load_vault_secret_data(short, operator)
        assert [f.place for f in failures] == [("example-project", "login", "latest")]
        await load_vault_secret_data(full, operator)
        assert failures == []


class _FailsForOneSecret:
    """A made-up store: the read of the target's own secret fails, others work."""

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        if secret_ref == "tenants/x/t":
            raise httpx.ConnectError("made-up store failure")
        return {"token": "made-up-token"}


class _ReadsTwoSecrets(_CatchesEverything):
    """Reads the target's secret, then a second secret; any error is "not reachable"."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        errors: list[Exception] = []
        for ref in (target.secret_ref, "made-up:tenants/x/second"):
            secret = SimpleNamespace(name=target.name, host=target.host, secret_ref=ref)
            try:
                await load_vault_secret_data(secret, operator)
            except Exception as exc:
                errors.append(exc)
        assert errors, "the store fails the read of the target's own secret"
        return unreachable_fingerprint(
            errors[0], vendor="example", product="caughtprod", probe_method="made-up read"
        )


async def test_a_good_read_of_a_second_secret_does_not_hide_a_failed_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The target's secret cannot be read, a second secret can: MEHO's failed
    # read still counts, so "not reachable" is not stored.
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (_ReadsTwoSecrets, None, None),
    )
    monkeypatch.setitem(
        credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _FailsForOneSecret()
    )
    await _target("rest-t")

    status, detail = await _rest("rest-t")

    assert status == 500
    assert detail["error"] == "fingerprint_failed"
    assert detail["exception_class"] == "ConnectError"
    assert await _stored("rest-t") == _GOOD


class _OwnHttpError(_CatchesEverything):
    """Reads the secret; when the read fails, raises an HTTP error of its own."""

    error: Exception = HTTPException(404, detail="made-up connector answer")
    #: Wrap the store's error: its own HTTP 503 with the error's text.
    wraps = False

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        try:
            await load_vault_secret_data(target, operator)
        except Exception as exc:
            if self.wraps:
                raise HTTPException(503, detail=str(exc)) from exc
            raise self.error from None
        if self.read_works:
            raise self.error
        raise AssertionError("the made-up store fails every read")

    #: The store read works; the connector's own error follows.
    read_works = False


@pytest.mark.parametrize(
    "connector_error",
    [
        {"error": HTTPException(404, detail="made-up connector answer")},
        {"error": StarletteHTTPException(404, detail="made-up connector answer")},
        {"wraps": True},
    ],
    ids=["own-fastapi", "own-starlette", "wraps-the-store-error"],
)
async def test_a_connector_error_after_a_failed_store_read_answers_from_the_record(
    monkeypatch: pytest.MonkeyPatch, connector_error: dict[str, Any]
) -> None:
    # A failed read at the store is on record: the answer is built from the
    # record, whatever error the connector raises, also one that repeats the
    # store's text.
    connector = type("_Own", (_OwnHttpError,), connector_error)
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (connector, None, None),
    )
    _use_store(monkeypatch, ValueError(f"made-up store failure {_PASSWORD}"))
    await _target("rest-t")
    await _target("op-t")

    with marker_check(_PASSWORD) as hits:
        status, detail = await _rest("rest-t")
        answer = await _operation("op-t")

    assert status == 500
    assert detail["error"] == "fingerprint_failed"
    assert detail["exception_class"] == "ValueError"
    assert detail["exception_message"] == _FIXED
    assert _PASSWORD not in str(detail)
    assert _PASSWORD not in str(answer)
    assert not hits, [hit[:40] for hit in hits]
    assert await _stored("rest-t") == _GOOD


async def test_a_connector_error_with_no_failed_read_keeps_its_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No failed secret read is on record: the connector's own message stays.
    connector = type("_Own", (_OwnHttpError,), {"read_works": True})
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (connector, None, None),
    )
    _use_store(monkeypatch, None)
    await _target("rest-t")

    status, detail = await _rest("rest-t")

    assert status == 404
    assert detail == "made-up connector answer"
    assert await _stored("rest-t") == _GOOD


class _VaultKind(_CatchesEverything):
    """A kind whose probe checks MEHO's own secret store; it reads no target secret."""

    probes_meho_secret_store = True

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        return FingerprintResult(
            vendor="hashicorp",
            product="vault",
            version="1.17",
            reachable=True,
            probed_at=datetime.now(UTC),
            probe_method="made-up health",
        )


async def test_the_field_map_check_runs_for_a_kind_that_probes_meho_secret_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The real field map check: a mapped source field the secret lacks.
    monkeypatch.setattr(
        targets_api, "check_secret_field_map_sources", check_secret_field_map_sources
    )
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (_VaultKind, None, None),
    )
    _use_store(monkeypatch, None)
    await _insert_target(
        tenant_id=_TENANT_ID,
        name="rest-t",
        product="caughtprod",
        host="up.test",
        secret_ref="made-up:tenants/x/t",
        secret_field_map={"username": "login"},
        fingerprint=dict(_GOOD),
    )

    status, detail = await _rest("rest-t")

    assert status == 422
    assert detail["kind"] == "secret_field_map_source_missing"
    assert await _stored("rest-t") == _GOOD


async def test_a_failed_field_map_read_logs_the_store_error_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The real field map read fails at the store: one log line with the
    # store's request ID and no text of the store.
    monkeypatch.setattr(
        targets_api, "check_secret_field_map_sources", check_secret_field_map_sources
    )
    error = hvac.exceptions.InternalServerError(
        f"made-up store failure {_PASSWORD}",
        method="GET",
        url="https://vault.test/v1/secret/data/tenants/x/t",
        json={"request_id": "made-up-request-id"},
    )
    _use_store(monkeypatch, error)
    await _insert_target(
        tenant_id=_TENANT_ID,
        name="rest-t",
        product="caughtprod",
        host="up.test",
        secret_ref="made-up:tenants/x/t",
        secret_field_map={"username": "user"},
        fingerprint=dict(_GOOD),
    )

    with marker_check(_PASSWORD) as hits, capture_logs() as logs:
        status, detail = await _rest("rest-t")

    lines = [line for line in logs if line.get("event") == "vault_request_failed"]
    assert len(lines) == 1, lines
    assert lines[0]["store_request_id"] == "made-up-request-id"
    assert not lines[0]["store_text"]
    assert status == 500
    assert _PASSWORD not in str(detail)
    assert not hits, [hit[:40] for hit in hits]
    assert await _stored("rest-t") == _GOOD


class _RetriesUnderTheOtherName(_CatchesEverything):
    """Reads the secret; after a failed read, reads it again under its other name."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        try:
            try:
                await load_vault_secret_data(target, operator)
            except httpx.ConnectError:
                ref = target.secret_ref
                other = ref.removeprefix("vault:") if ref.startswith("vault:") else f"vault:{ref}"
                again = SimpleNamespace(name=target.name, host=target.host, secret_ref=other)
                await load_vault_secret_data(again, operator)
            request = httpx.Request("GET", "https://up.test/api")
            response = httpx.Response(401, request=request)
            raise httpx.HTTPStatusError("made-up 401", request=request, response=response)
        except Exception as exc:
            return unreachable_fingerprint(
                exc, vendor="example", product="caughtprod", probe_method="made-up read"
            )


@pytest.mark.parametrize("secret_ref", ["tenants/x/t", "vault:tenants/x/t"])
async def test_a_retry_under_the_other_name_of_the_secret_repairs_the_read(
    monkeypatch: pytest.MonkeyPatch, secret_ref: str
) -> None:
    # Vault is the default store: both names read the same secret. The retry
    # under the other name works, so the system's 401 is the stored result.
    monkeypatch.setattr(
        targets_api,
        "resolve_connector_or_label",
        lambda t, for_probe=False: (_RetriesUnderTheOtherName, None, None),
    )
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "vault", _FirstReadFails())
    await _insert_target(
        tenant_id=_TENANT_ID,
        name="rest-t",
        product="caughtprod",
        host="up.test",
        secret_ref=secret_ref,
        fingerprint=dict(_GOOD),
    )

    status, body = await _rest("rest-t")

    assert status == 200
    stored = await _stored("rest-t")
    assert stored is not None
    assert stored["reason"] == "auth_failed"
    assert body["reachable"] is False


async def test_a_good_read_under_another_mount_keeps_the_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The same path under another Vault mount is another secret.
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "vault", _FirstReadFails())
    operator = Operator(
        sub="caught-secret-read",
        name=None,
        email=None,
        raw_jwt="",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )
    secret = SimpleNamespace(name="t", host="up.test", secret_ref="vault:tenants/x/t")
    with watch_secret_reads() as failures:
        with pytest.raises(httpx.ConnectError):
            await load_vault_secret_data(secret, operator, mount="secret")
        await load_vault_secret_data(secret, operator, mount="other")
        assert [(f.kind, f.place, f.fault) for f in failures] == [
            ("vault", ("secret", "tenants/x/t"), "store_error")
        ]
        await load_vault_secret_data(secret, operator, mount="secret")
        assert failures == []


def _failure(error: BaseException, path: str) -> SecretReadFailure:
    """The record of a failed read of *path* in a made-up store."""
    return SecretReadFailure(error, "store_error", "made-up", (path,))


def test_a_watch_inside_another_one_hides_no_error() -> None:
    error = _failure(OSError("made-up store failure"), "a")
    with watch_secret_reads() as outer:
        with watch_secret_reads() as inner:
            note_secret_read_failure(error)
        assert inner == [error]
    assert outer == [error]
    # A read of the same secret that works later empties both lists.
    with watch_secret_reads() as outer:
        with watch_secret_reads() as inner:
            note_secret_read_failure(error)
            note_secret_read_success(kind="made-up", place=("a",))
        assert inner == []
    assert outer == []
    # Outside a watch a note goes nowhere and raises nothing.
    note_secret_read_failure(error)
    note_secret_read_success(kind="made-up", place=("a",))


def test_a_good_read_clears_only_the_errors_of_the_same_secret() -> None:
    first = _failure(OSError("made-up failure of secret a"), "a")
    second = _failure(OSError("made-up failure of secret b"), "b")
    with watch_secret_reads() as failures:
        note_secret_read_failure(first)
        note_secret_read_failure(second)
        note_secret_read_success(kind="made-up", place=("c",))
        assert failures == [first, second]
        note_secret_read_success(kind="other-kind", place=("b",))
        assert failures == [first, second]
        note_secret_read_success(kind="made-up", place=("b",))
        assert failures == [first]
        note_secret_read_success(kind="made-up", place=("a",))
        assert failures == []
