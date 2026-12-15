# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""During a probe, no log line holds the text of a secret store's error.

Two cases, each with a made-up password in the store's text, through the
REST probe and the ``targets.probe`` operation: a connector that retries a
failed secret read inside its handler and lets the retry's error out, and a
refused store login that the connector catches. The answers and the stored
result stay as they are; no rendered log line holds the password. The
console re-probe has the same cases in ``test_ui_connectors_view.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import hvac.exceptions
import pytest
import pytest_asyncio
import requests.exceptions
from fastapi import HTTPException
from sqlalchemy import select

from meho_backplane.api.v1 import targets as targets_api
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.store_errors import log_holds_store_text
from meho_backplane.connectors._shared import credential_backend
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

from ._log_marker import marker_check
from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._targets_helpers import _insert_target
from ._vault_fakes import install_fake_client

_TENANT = uuid.UUID(DEFAULT_TENANT_ID)
#: A made-up password in the text of the store's error.
_PASSWORD = "made-up-password-8b2"
#: The good record that each test stores first.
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
_FIXED = "MEHO could not read the secret of the target from the secret store."


class _RetryStore:
    """A made-up store: each first read fails with a store 500, each retry times out."""

    def __init__(self) -> None:
        self.reads = 0

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        self.reads += 1
        if self.reads % 2 == 1:
            raise hvac.exceptions.InternalServerError(f"store answer: {_PASSWORD}")
        raise requests.exceptions.Timeout("timed out")


class _Retries(Connector):
    """Reads the secret, retries in its handler, and lets the retry's error out."""

    product = "retryprod"
    version = "1"
    impl_id = "retryprod-test"

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        try:
            await load_vault_secret_data(target, operator)
        except Exception:
            await load_vault_secret_data(target, operator)
        raise AssertionError("the reads must fail in this test")

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError


class _CatchesTheLogin(_Retries):
    """Reads the secret and turns any error into "not reachable"."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        try:
            await load_vault_secret_data(target, operator)
        except Exception as exc:
            return FingerprintResult(
                vendor="example",
                product="retryprod",
                reachable=False,
                probed_at=datetime.now(UTC),
                probe_method="made-up read",
                extras={"error": type(exc).__name__},
            )
        raise AssertionError("the login must fail in this test")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.delenv("TARGETS_PROBE_REASON", raising=False)
    get_settings.cache_clear()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    reset_dispatcher_caches()


@pytest_asyncio.fixture(autouse=True)
async def _registered_op(_settings_env: None) -> AsyncIterator[None]:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_probe_operation(embedding_service=service)
    yield


def _use(monkeypatch: pytest.MonkeyPatch, cls: type[Connector]) -> None:
    monkeypatch.setattr(
        targets_api, "resolve_connector_or_label", lambda t, for_probe=False: (cls, None, None)
    )


def _operator(kind: PrincipalKind = PrincipalKind.USER) -> Operator:
    return Operator(
        sub="probe-log-test",
        name=None,
        email=None,
        raw_jwt="fake.jwt.value",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
    )


async def _target(name: str, secret_ref: str, field_map: dict[str, str] | None = None) -> None:
    await _insert_target(
        tenant_id=_TENANT,
        name=name,
        product="retryprod",
        host="up.test",
        secret_ref=secret_ref,
        secret_field_map=field_map,
        fingerprint=dict(_GOOD),
    )


async def _stored(name: str) -> Any:
    async with get_sessionmaker()() as session:
        row = (await session.execute(select(TargetORM).where(TargetORM.name == name))).scalar_one()
    return row.fingerprint


async def _both_paths() -> tuple[tuple[int, Any], dict[str, Any]]:
    async with get_sessionmaker()() as session, session.begin():
        try:
            with bound_target_view(WHOLE_TENANT):
                rest: tuple[int, Any] = (
                    200,
                    await targets_api.probe_target("rest-t", operator=_operator(), session=session),
                )
        except HTTPException as exc:
            rest = (exc.status_code, exc.detail)
    operation = await call_operation(
        # ``targets.probe`` is ``caution``: a person in the web console runs it at once.
        _operator().model_copy(update={"web_session": True}),
        {
            "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
            "op_id": TARGETS_PROBE_OP_ID,
            "params": {"name": "op-t"},
        },
    )
    return rest, operation


async def test_a_failed_retry_in_a_probe_logs_no_store_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use(monkeypatch, _Retries)
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _RetryStore())
    await _target("rest-t", "made-up:tenants/x/rest-t")
    await _target("op-t", "made-up:tenants/x/op-t")

    with marker_check(_PASSWORD) as hits:
        (status, detail), operation = await _both_paths()

    assert status == 500
    assert detail["error"] == "fingerprint_failed"
    assert detail["exception_class"] == "TargetSecretReadFailedError"
    assert operation["status"] == "error"
    assert _PASSWORD not in str(detail)
    assert _PASSWORD not in str(operation)
    assert await _stored("rest-t") == _GOOD
    assert await _stored("op-t") == _GOOD
    assert not hits, [hit[:60] for hit in hits]


async def test_a_refused_login_in_a_probe_logs_no_store_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use(monkeypatch, _CatchesTheLogin)
    install_fake_client(
        monkeypatch,
        login_exc=hvac.exceptions.Forbidden(f"permission denied {_PASSWORD}"),
    )
    await _target("rest-t", f"tenants/{_TENANT}/rest-t")
    await _target("op-t", f"tenants/{_TENANT}/op-t")

    with marker_check(_PASSWORD) as hits:
        (status, detail), operation = await _both_paths()

    assert status == 500
    assert detail["error"] == "fingerprint_failed"
    assert detail["exception_class"] == "VaultRoleDeniedError"
    assert detail["exception_message"] == _FIXED
    assert operation["status"] == "error"
    assert await _stored("rest-t") == _GOOD
    assert await _stored("op-t") == _GOOD
    assert not hits, [hit[:60] for hit in hits]


@pytest.mark.parametrize(
    ("kind", "code"),
    [(hvac.exceptions.InvalidPath, 422), (hvac.exceptions.Forbidden, 422)],
    ids=["missing", "refused"],
)
async def test_a_missing_or_refused_read_in_a_probe_logs_no_store_text(
    monkeypatch: pytest.MonkeyPatch, kind: type[hvac.exceptions.VaultError], code: int
) -> None:
    _use(monkeypatch, _CatchesTheLogin)
    install_fake_client(monkeypatch, read_exc=kind(f"store answer: {_PASSWORD}"))
    await _target("rest-t", f"tenants/{_TENANT}/rest-t")
    await _target("op-t", f"tenants/{_TENANT}/op-t")

    with marker_check(_PASSWORD) as hits:
        (status, detail), operation = await _both_paths()

    assert status == code
    assert operation["status"] == "error"
    assert _PASSWORD not in str(detail)
    assert _PASSWORD not in str(operation)
    assert await _stored("rest-t") == _GOOD
    assert await _stored("op-t") == _GOOD
    assert not hits, [hit[:60] for hit in hits]


#: A field map whose source field is in the secret, so its check reads the secret.
_FIELD_MAP = {"username": "user"}


async def test_a_refused_login_with_a_field_map_in_a_probe_logs_no_store_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The check of the field map reads the secret first: the real check, no mock.
    _use(monkeypatch, _CatchesTheLogin)
    install_fake_client(
        monkeypatch,
        login_exc=hvac.exceptions.Forbidden(f"permission denied {_PASSWORD}"),
    )
    await _target("rest-t", f"tenants/{_TENANT}/rest-t", _FIELD_MAP)
    await _target("op-t", f"tenants/{_TENANT}/op-t", _FIELD_MAP)

    with marker_check(_PASSWORD) as hits:
        (status, detail), operation = await _both_paths()

    assert status == 500
    assert detail["error"] == "fingerprint_failed"
    assert operation["status"] == "error"
    assert await _stored("rest-t") == _GOOD
    assert await _stored("op-t") == _GOOD
    assert not hits, [hit[:60] for hit in hits]


class _ReadsOnce(_Retries):
    """Reads the secret once and finds the system."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        assert operator is not None
        await load_vault_secret_data(target, operator)
        return FingerprintResult(
            vendor="example",
            product="retryprod",
            version="2.0",
            reachable=True,
            probed_at=datetime.now(UTC),
            probe_method="made-up read",
        )


@pytest.mark.parametrize("field_map", [None, _FIELD_MAP], ids=["no-field-map", "field-map"])
async def test_every_store_call_of_a_probe_runs_inside_the_log_guard(
    monkeypatch: pytest.MonkeyPatch, field_map: dict[str, str] | None
) -> None:
    # Each login and each read of the store records whether the guard is on.
    _use(monkeypatch, _ReadsOnce)
    fake = install_fake_client(monkeypatch, secret={"user": "made-up-user", "token": "x"})
    guard_on: list[bool] = []
    login, read = fake.auth.jwt.jwt_login, fake.secrets.kv.v2.read_secret_version

    def _login(*args: Any, **kwargs: Any) -> Any:
        guard_on.append(not log_holds_store_text())
        return login(*args, **kwargs)

    def _read(*args: Any, **kwargs: Any) -> Any:
        guard_on.append(not log_holds_store_text())
        return read(*args, **kwargs)

    monkeypatch.setattr(fake.auth.jwt, "jwt_login", _login)
    monkeypatch.setattr(fake.secrets.kv.v2, "read_secret_version", _read)
    await _target("rest-t", f"tenants/{_TENANT}/rest-t", field_map)
    await _target("op-t", f"tenants/{_TENANT}/op-t", field_map)

    (status, _), operation = await _both_paths()

    assert status == 200
    assert operation["status"] == "ok"
    # Two paths, a login and a read each, and one more of each for the field map.
    assert len(guard_on) == (8 if field_map else 4)
    assert all(guard_on), guard_on
