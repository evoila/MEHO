# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every connector kind of the registry, against answers MEHO cannot use.

The kinds come from the core registry, so a new kind is covered without a
new row. Each runs through the shared probe path
(``probe_and_store_fingerprint``, as with the switch ``TARGETS_PROBE_REASON``
on, so a failed probe is stored) against a stand-in system on the loopback
address that answers every request with one of twelve unusable answers: an
empty list, an empty object, a text, an HTML page, a number, an object with
wrong types, an answer with no body, cut-off JSON, a version inside a
sentence, a version followed by other text, and two version lines with
other text in brackets.

* HTTP kinds on the shared ``httpx`` client: the stand-in is the client's
  transport, so a kind that calls a fixed vendor address (a cloud login)
  gets the answer too.
* Kubernetes (``aiohttp``) and the Vault kinds (``hvac``): a stand-in HTTP
  server.
* SSH kinds: a stand-in SSH server that takes any password and prints the
  answer for every command.
* PostgreSQL, MSSQL and MongoDB: a stand-in that sends the answer as the
  first bytes of the connection and closes it.

For each case: no HTTP 500, a stored result, a reason from the fixed list
when the result is "not reachable", and no text of the answer in the
stored result or in a log line.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import ssl
import tempfile
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args
from uuid import UUID

import asyncssh
import httpx
import hvac.exceptions
import pytest
from aiohttp import web
from fastapi import HTTPException
from structlog.testing import capture_logs

from meho_backplane.api.v1 import targets as targets_api
from meho_backplane.auth import vault as auth_vault
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.principal_block import PrincipalBlockedStepError
from meho_backplane.auth.vault import VaultClientError
from meho_backplane.connectors import registry
from meho_backplane.connectors._shared import credential_backend, gsm_creds, vault_creds
from meho_backplane.connectors._shared.credential_backend import (
    CredentialsReadError,
    UnknownCredentialBackendError,
)
from meho_backplane.connectors._shared.fingerprint import SECRET_READ_PATH_ERRORS
from meho_backplane.connectors._shared.vault_creds import (
    TargetSecretForbiddenError,
    TargetSecretNotFoundError,
    TargetSecretReadFailedError,
)
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.adapters.ssh import SshConnector
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.mssql import session as mssql_session
from meho_backplane.connectors.schemas import ProbeFailureReason
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.settings import get_settings
from tests._probe_store_session import stored_probe_session

from .test_probe_reason_by_kind import _self_signed

_TENANT = UUID("00000000-0000-0000-0000-00000000bbbb")
_MARK = "UNUSABLE-ANSWER-MARK"
#: name -> (content type, body)
_ANSWERS: dict[str, tuple[str, bytes]] = {
    "empty-list": ("application/json", b"[]"),
    "empty-object": ("application/json", b"{}"),
    "text": ("text/plain", f"{_MARK} text".encode()),
    "html": ("text/html", f"<html><title>{_MARK}</title><body>sign in</body></html>".encode()),
    "number": ("application/json", b"42"),
    "wrong-types": (
        "application/json",
        json.dumps(
            dict.fromkeys(
                (
                    "version",
                    "harbor_version",
                    "data",
                    "servers",
                    "items",
                    "status",
                    "gitVersion",
                    "git_version",
                    "code",
                    "success",
                    "value",
                    "realm",
                    "sealed",
                    "initialized",
                ),
                7,
            )
        ).encode(),
    ),
    "no-body": ("application/json", b""),
    "cut-json": ("application/json", f'{{"version": "{_MARK}", "da'.encode()),
    # Two answers that hold a version but are not a version line.
    "version-in-a-sentence": (
        "text/plain",
        f"Could not start BIND 9.18.24 {_MARK}\nsecond line".encode(),
    ),
    "version-then-text": ("text/plain", f"2.7.2 is unavailable {_MARK}".encode()),
    # A version line with other text in brackets.
    "bracket-text": (
        "text/plain",
        f"BIND 9.18.24 (service failed {_MARK})\n2.7.2 (update failed {_MARK})".encode(),
    ),
    "bracket-text-pfsense": ("text/plain", f"2.7.2 (update failed {_MARK})".encode()),
}
_REASONS = set(get_args(ProbeFailureReason))


def _kinds() -> dict[str, type[Connector]]:
    """One connector class per kind (product) of the core registry."""
    registry._eager_import_connectors()
    kinds: dict[str, type[Connector]] = {}
    for (product, _version, _impl), cls in sorted(registry.all_connectors_v2().items()):
        if product and cls not in kinds.values():
            kinds.setdefault(product, cls)
    return kinds


_KINDS = _kinds()


class _StandIns:
    """The stand-in systems, on their own event loop. ``answer`` is the current case."""

    def __init__(self) -> None:
        self.answer: tuple[str, bytes] = _ANSWERS["empty-object"]
        self.loop = asyncio.new_event_loop()
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self.client_key = asyncssh.generate_private_key("ssh-ed25519")
        self._folder = tempfile.TemporaryDirectory(prefix="unusable-answers-")
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()
        asyncio.run_coroutine_threadsafe(self._start(), self.loop).result(30)

    async def _start(self) -> None:
        async def answer(_request: web.Request) -> web.Response:
            content_type, body = self.answer
            return web.Response(status=200, body=body, headers={"Content-Type": content_type})

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", answer)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        self.http = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        cert, key = _self_signed(Path(self._folder.name))
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(cert, key)
        tls_site = web.TCPSite(self._runner, "127.0.0.1", 0, ssl_context=context)
        await tls_site.start()
        self.https = tls_site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

        stand_ins = self

        class _AnyPassword(asyncssh.SSHServer):
            def begin_auth(self, username: str) -> bool:
                return True

            def password_auth_supported(self) -> bool:
                return True

            def validate_password(self, username: str, password: str) -> bool:
                return True

            def public_key_auth_supported(self) -> bool:
                return True

            def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
                return True

        async def _process(process: asyncssh.SSHServerProcess[Any]) -> None:
            process.stdout.write(stand_ins.answer[1].decode(errors="replace"))
            process.exit(0)

        self._ssh = await asyncssh.create_server(
            _AnyPassword,
            "127.0.0.1",
            0,
            server_host_keys=[self.host_key],
            process_factory=_process,
        )
        self.ssh = self._ssh.sockets[0].getsockname()[1]

        async def _raw(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(self.answer[1] or b"\x00")
            await writer.drain()
            writer.close()

        self._raw = await asyncio.start_server(_raw, "127.0.0.1", 0)
        self.raw = self._raw.sockets[0].getsockname()[1]

    async def _stop(self) -> None:
        self._ssh.close()
        self._raw.close()
        await self._runner.cleanup()

    def close(self) -> None:
        asyncio.run_coroutine_threadsafe(self._stop(), self.loop).result(30)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(10)
        self._folder.cleanup()

    def secret(self) -> dict[str, object]:
        key = self.host_key.export_public_key().decode().strip()
        return {
            "username": "u",
            "password": "p",
            "sql_username": "u",
            "sql_password": "p",
            "token": "made-up-token",
            "api_token": "made-up-token",
            "client_id": "00000000-0000-0000-0000-000000000003",
            "client_secret": "made-up-secret",
            "known_hosts": f"[127.0.0.1]:{self.ssh} {key}\n[up.test]:{self.ssh} {key}",
            "ssh_private_key": self.client_key.export_private_key().decode(),
            "tenant_id": _GUID_TENANT,
            "kubeconfig": json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "clusters": [{"name": "c", "cluster": {"server": "https://up.test:1"}}],
                    "users": [{"name": "u", "user": {"token": "made-up-token"}}],
                    "contexts": [{"name": "x", "context": {"cluster": "c", "user": "u"}}],
                    "current-context": "x",
                }
            ),
        }


@pytest.fixture(autouse=True)
def _settings_for_the_stored_target(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The settings a real session needs; the probe stores its result through one."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(scope="module")
def stand_ins() -> Iterator[_StandIns]:
    systems = _StandIns()
    yield systems
    systems.close()


class _FakeStore:
    """A credential store that gives every kind a made-up login."""

    def __init__(self, systems: _StandIns) -> None:
        self._systems = systems

    async def load_secret_data(
        self, secret_ref: str, operator: Any, *, target_name: str, mount: str
    ) -> dict[str, object]:
        return self._systems.secret()


def _port(cls: type[Connector], systems: _StandIns) -> int:
    if issubclass(cls, SshConnector):
        return systems.ssh
    if issubclass(cls, HttpConnector):
        return systems.http
    if cls.product in ("postgres", "mssql", "mongodb"):
        return systems.raw
    return systems.https  # Kubernetes: its own aiohttp client over TLS.


_GUID_SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
_GUID_TENANT = "00000000-0000-0000-0000-000000000002"
#: Target settings a kind refuses to run without (its own check of the
#: target). With them the kind sends its requests, and gets the answer.
_TARGET_SETTINGS: dict[str, dict[str, Any]] = {
    "azure": {
        "host": "management.azure.com",
        "port": None,
        "verify_tls": True,
        "extras": {"subscription_id": _GUID_SUBSCRIPTION, "tenant_id": _GUID_TENANT},
    },
    "entra": {
        "host": "graph.microsoft.com",
        "port": None,
        "verify_tls": True,
        "extras": {"tenant_id": _GUID_TENANT},
    },
    "gcloud": {
        "extras": {
            "gcp_project": "example-project",
            "gcp_impersonate_sa": "probe@example-project.iam.gserviceaccount.com",
        }
    },
}


def _prepare(
    monkeypatch: pytest.MonkeyPatch, stand_ins: _StandIns, product: str, answer: str, store: Any
) -> tuple[TargetORM, Operator]:
    """The stand-ins answer *answer*; the credential store is *store*."""
    cls = _KINDS[product]
    stand_ins.answer = _ANSWERS[answer]
    content_type, body = _ANSWERS[answer]

    async def _transport(self: Any, request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": content_type}, content=body)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _transport)
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "fake", store)
    monkeypatch.setenv("MEHO_TARGET_SSRF_ALLOWLIST", "127.0.0.0/8")
    loopback = [ipaddress.ip_address("127.0.0.1")]
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda _h: loopback)
    monkeypatch.setattr(mssql_session, "DEFAULT_LOGIN_TIMEOUT_S", 2)
    monkeypatch.setattr(
        "meho_backplane.connectors.vault.connector.get_settings",
        lambda: SimpleNamespace(
            vault_addr=f"http://127.0.0.1:{stand_ins.http}",
            vault_namespace=None,
            vault_timeout_seconds=3,
        ),
    )
    settings: dict[str, Any] = {
        "host": "up.test",
        "port": _port(cls, stand_ins),
        "verify_tls": False,
        "extras": {"scheme": "http", "app_id": "meho", "managed_realm": "example"},
        **_TARGET_SETTINGS.get(product, {}),
    }
    target = TargetORM(
        id=uuid.uuid4(),
        tenant_id=_TENANT,
        name=f"t-{product}",
        aliases=[],
        product=product,
        version=None,
        secret_ref="fake:tenants/x/t",
        auth_model="shared_service_account",
        vpn_required=False,
        **settings,
    )
    operator = Operator(
        sub="unusable-answers",
        raw_jwt="a.b.c",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
    )
    return target, operator


def _own_secret_store(product: str) -> bool:
    """The Vault kinds probe MEHO's own Vault: no net, answers as on v0.49.0."""
    return bool(getattr(_KINDS[product], "probes_meho_secret_store", False))


@pytest.mark.parametrize("answer", sorted(_ANSWERS))
@pytest.mark.parametrize("product", sorted(_KINDS))
def test_an_unusable_answer_is_stored_with_a_reason(
    monkeypatch: pytest.MonkeyPatch, stand_ins: _StandIns, product: str, answer: str
) -> None:
    target, operator = _prepare(monkeypatch, stand_ins, product, answer, _FakeStore(stand_ins))

    async def _probe() -> None:
        # The stored result, as with the switch ``TARGETS_PROBE_REASON`` on.
        async with stored_probe_session(target, operator) as session:
            await targets_api.probe_and_store_fingerprint(
                session,
                target,
                operator=operator,
                asked_as=target.name,
                store_target_errors=True,
            )

    with capture_logs() as logs:
        try:
            asyncio.run(asyncio.wait_for(_probe(), 60))
        except HTTPException as exc:
            if not _own_secret_store(product):
                pytest.fail(f"{product}/{answer}: HTTP {exc.status_code}, nothing stored")
            assert target.fingerprint is None  # As on v0.49.0: nothing stored.
            return

    stored = target.fingerprint
    assert stored is not None, f"{product}/{answer}: nothing stored"
    if stored["reachable"]:
        assert "reason" not in stored  # A success record holds no reason.
    else:
        assert stored["reason"] in _REASONS, stored
    assert _MARK not in json.dumps(stored), stored
    assert not [entry for entry in logs if _MARK in repr(entry)]


def _secret_path_errors() -> dict[str, Exception]:
    """One error of each class of MEHO's own secret read path."""
    timeout = TimeoutError("made-up timeout")
    return {
        "CredentialsReadError": CredentialsReadError("made-up read error"),
        "TargetSecretNotFoundError": TargetSecretNotFoundError(target_name="t", secret_ref="r"),
        "TargetSecretForbiddenError": TargetSecretForbiddenError(target_name="t", secret_ref="r"),
        "TargetSecretReadFailedError": TargetSecretReadFailedError(target_name="t", cause=timeout),
        "VaultClientError": VaultClientError("made-up login error"),
        "UnknownCredentialBackendError": UnknownCredentialBackendError("made-up kind"),
        "VaultError": hvac.exceptions.InternalServerError("made-up store error"),
        "PrincipalBlockedStepError": PrincipalBlockedStepError(unavailable=True),
    }


def test_every_error_class_of_the_secret_read_path_is_exempt() -> None:
    """Walk the modules of the read path: no error class may be missing from the list."""
    modules = (vault_creds, credential_backend, gsm_creds, auth_vault)
    classes = [
        value
        for module in modules
        for value in vars(module).values()
        if isinstance(value, type)
        and issubclass(value, BaseException)
        and value.__module__ == module.__name__
    ]
    assert classes
    missing = [cls.__name__ for cls in classes if not issubclass(cls, SECRET_READ_PATH_ERRORS)]
    assert missing == [], f"add these to SECRET_READ_PATH_ERRORS, with the reason: {missing}"
    names = {type(error).__name__ for error in _secret_path_errors().values()}
    assert len(names) == len(SECRET_READ_PATH_ERRORS)
