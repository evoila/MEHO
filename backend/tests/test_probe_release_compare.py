# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The probe of every connector kind, against release 0.49.0.

The same case table runs on release 0.49.0 and on this tree, over every
connector kind of the core registry. On the release it records the answers
(``MEHO_PROBE_RELEASE_RECORD=<file>``); the file is
``tests/fixtures/probe_release_v0_49_0.json``. On this tree, with the switch
``TARGETS_PROBE_REASON`` off, the REST answer and the ``targets.probe``
answer must equal the release's for every kind and case, and the stored
record may differ only by the closed list :data:`_ALLOWED`. Two cases differ
on purpose. When MEHO's read of the target's secret fails and the kind
catches that error itself, the release stored the kind's "not reachable";
this tree answers what the release gave when the error left the probe, with
a fixed message in place of the error's text, and keeps the record
(:func:`_let_out`). When the kind lets an error of that read at the store
out of the probe, the status and the error class are the release's, and
only the message differs: the fixed message in place of the store's text.
And where the release answered "reachable" to an answer that is not the
product's own, this tree answers the kind's own "not reachable"
(:data:`_FAILS_CLOSED_SINCE_RELEASE`).

The faults go in at the transport, through each kind's real read:

* HTTP kinds (the shared ``httpx`` client): the client's transport answers
  401 or 403, or fails with a certificate error or a connect timeout.
* Kubernetes (``aiohttp``): a stand-in HTTPS server answers 401 or 403, or
  presents a certificate MEHO does not trust.
* The Vault kinds (``hvac``): a stand-in HTTP server answers 401 or 403.
* SSH kinds: a stand-in SSH server refuses the password (401).
* PostgreSQL: a stand-in answers "password authentication failed" (401); a
  stand-in that never answers gives the timeout.
* MSSQL and MongoDB: a stand-in that never answers gives the timeout.
* Every kind: the address rule refuses the address, the name has no address,
  and MEHO's read of the target's secret fails with an error class this
  test makes up (at the real read step, through a made-up credential store).

``success`` and ``raises`` stub the connector's ``fingerprint`` at its edge:
they test what MEHO does with a result or an error, not the kind's read.

Cases a kind cannot run this way are named in :data:`_NOT_RUN`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import json
import os
import re
import ssl
import struct
import tempfile
import threading
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import asyncssh
import httpx
import pytest
import pytest_asyncio
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
from fastapi.responses import JSONResponse

from meho_backplane.api.v1 import targets as targets_api
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors import registry
from meho_backplane.connectors._shared import credential_backend, dial_guard
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.adapters.ssh import SshConnector
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.mssql import session as mssql_session
from meho_backplane.connectors.schemas import FingerprintResult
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

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._targets_helpers import _insert_target

#: The real connect-time refusal of a name with no address (the test suite's
#: own fixture turns it off for made-up names; this test turns it on again).
_REAL_UNRESOLVED = dial_guard._unresolved
_FIXTURE = Path(__file__).parent / "fixtures" / "probe_release_v0_49_0.json"
_RECORD = os.environ.get("MEHO_PROBE_RELEASE_RECORD")
_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)
_CASES = (
    "success",
    "raises",
    "refused",
    "no-address",
    "401",
    "403",
    "tls",
    "timeout",
    "secret-read",
    "secret-read-timeout",
    "secret-read-oserror",
    "secret-read-connectionerror",
    "secret-read-valueerror",
    "secret-read-runtimeerror",
    "secret-read-httpx-connect",
)
#: A good record stored before each probe.
_GOOD = {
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


class _MadeUpStoreError(Exception):
    """An error class no code of MEHO knows: the secret read step raises it."""


def _kinds() -> dict[str, type[Connector]]:
    registry._eager_import_connectors()
    kinds: dict[str, type[Connector]] = {}
    for (product, _version, _impl), cls in sorted(registry.all_connectors_v2().items()):
        if product and cls not in kinds.values():
            kinds.setdefault(product, cls)
    return kinds


_KINDS = _kinds()


def _transport_kind(product: str) -> str:
    cls = _KINDS[product]
    if issubclass(cls, SshConnector):
        return "ssh"
    if issubclass(cls, HttpConnector):
        return "http"
    if product in ("postgres", "mssql", "mongodb", "k8s", "vault"):
        return product
    return "http"


#: Cases a kind cannot run through its real read here, with the reason.
_NOT_RUN: dict[tuple[str, str], str] = {
    **{(k, "403"): "an SSH login has no 403" for k in _KINDS if _transport_kind(k) == "ssh"},
    **{(k, "tls"): "SSH uses no TLS" for k in _KINDS if _transport_kind(k) == "ssh"},
    **{
        (k, "timeout"): "the SSH client waits 120 s for a silent server"
        for k in _KINDS
        if _transport_kind(k) == "ssh"
    },
    ("postgres", "403"): "a PostgreSQL login has no 403",
    ("postgres", "tls"): "the probe asks for no TLS",
    ("mssql", "401"): "no stand-in speaks the TDS login",
    ("mssql", "403"): "no stand-in speaks the TDS login",
    ("mssql", "tls"): "no stand-in speaks the TDS login",
    ("mongodb", "401"): "no stand-in speaks the MongoDB protocol",
    ("mongodb", "403"): "no stand-in speaks the MongoDB protocol",
    ("mongodb", "tls"): "the probe asks for no TLS",
    ("k8s", "timeout"): "the Kubernetes fingerprint sets no client timeout",
    ("vault", "tls"): "MEHO's own Vault address comes from the settings",
    ("vault", "timeout"): "MEHO's own Vault address comes from the settings",
}


@dataclass(frozen=True)
class _Allowed:
    """One way this tree may differ from the release, and how the compare lets it.

    Exactly one of the three is set: a field the stored record may add, a
    field of ``extras`` whose value is masked, or a text whose part after
    its first words is masked.
    """

    why: str
    added_field: str | None = None
    masked_extra: str | None = None
    text: re.Pattern[str] | None = None


#: The only ways this tree may differ from the release: the closed list. The
#: compare takes its allowed fields and masks from here and from nowhere else,
#: so any other difference fails the test.
_ALLOWED: dict[str, _Allowed] = {
    "reason": _Allowed(
        "a failed probe stores why it failed (the Task's rule 1)", added_field="reason"
    ),
    "refusal": _Allowed(
        "a refused address keeps the address rule's own text (rule 5)", added_field="refusal"
    ),
    "extras.error": _Allowed(
        "the stored error is the class name and the reason, not the system's text (rule 7)",
        masked_extra="error",
    ),
    "address-rule-text": _Allowed(
        "the address rule's own refusal text gained a sentence on main after "
        "0.49.0, not in this change: its text is compared by its first words",
        text=re.compile(
            r"(target destination is not a public address"
            r"|target host name does not resolve)[^\n\"']*"
        ),
    ),
}


def _added_fields(*names: str) -> frozenset[str]:
    """The record fields that the entries *names* of :data:`_ALLOWED` let this tree add.

    With no name: every added field of the list. A name that is not in the
    list, or that adds no field, fails.
    """
    entries = [_ALLOWED[name] for name in names] if names else list(_ALLOWED.values())
    fields = {entry.added_field for entry in entries if entry.added_field is not None}
    assert not names or len(fields) == len(names), names
    return frozenset(fields)


#: The ``Date`` header a stand-in sends: the time of the run, not an answer.
_DATE_HEADER = re.compile(r"'Date': '[^']*'")


def _plain(value: Any) -> Any:
    """*value* with no control character: a line break or a tab becomes text.

    The fixture holds no control character, so both sides of the compare
    are made plain the same way.
    """
    if isinstance(value, str):
        return value.replace("\r", "").replace("\n", " | ").replace("\t", " ")
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _write_record() -> None:
    """The fixture: one compact JSON line per entry, no control character."""
    assert _RECORD
    lines = [
        f"{json.dumps(key)}: {json.dumps(_plain(_RECORDED[key]), sort_keys=True)}"
        for key in sorted(_RECORDED)
    ]
    Path(_RECORD).write_text("{\n" + ",\n".join(lines) + "\n}\n", encoding="utf-8")


def _normal(value: Any) -> Any:
    """*value* with what differs between two runs, or by :data:`_ALLOWED`, masked."""
    if isinstance(value, str):
        value = _plain(value)
        for entry in _ALLOWED.values():
            if entry.text is not None:
                value = entry.text.sub(r"\1 <rule text>", value)
        return _DATE_HEADER.sub("'Date': '<date>'", value)
    if isinstance(value, dict):
        return {key: _normal(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normal(item) for item in value]
    return value


def _self_signed(folder: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "up.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("up.test")]), False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _StandIns:
    """Stand-in systems on the loopback address, on their own event loop."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.host_key = asyncssh.generate_private_key("ssh-ed25519")
        self.client_key = asyncssh.generate_private_key("ssh-ed25519")
        self._folder = tempfile.TemporaryDirectory(prefix="probe-release-")
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()
        asyncio.run_coroutine_threadsafe(self._start(), self.loop).result(30)

    async def _site(self, status: int, *, tls: bool) -> int:
        async def answer(_request: web.Request) -> web.Response:
            return web.json_response({"message": "made-up"}, status=status)

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", answer)
        runner = web.AppRunner(app)
        await runner.setup()
        self._runners.append(runner)
        context = None
        if tls:
            cert, key = _self_signed(Path(self._folder.name))
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            context.load_cert_chain(cert, key)
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
        await site.start()
        return int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

    async def _start(self) -> None:
        self._runners: list[web.AppRunner] = []
        self.https_401 = await self._site(401, tls=True)
        self.https_403 = await self._site(403, tls=True)
        self.https_200 = await self._site(200, tls=True)
        self.http_401 = await self._site(401, tls=False)
        self.http_403 = await self._site(403, tls=False)

        class _DenyEveryPassword(asyncssh.SSHServer):
            def begin_auth(self, username: str) -> bool:
                return True

            def password_auth_supported(self) -> bool:
                return True

            def validate_password(self, username: str, password: str) -> bool:
                return False

        self._ssh = await asyncssh.create_server(
            _DenyEveryPassword, "127.0.0.1", 0, server_host_keys=[self.host_key]
        )
        self.ssh = int(self._ssh.sockets[0].getsockname()[1])
        self._pg = await asyncio.start_server(self._postgres, "127.0.0.1", 0)
        self.pg = int(self._pg.sockets[0].getsockname()[1])
        self._silent = await asyncio.start_server(self._never_answer, "127.0.0.1", 0)
        self.silent = int(self._silent.sockets[0].getsockname()[1])

    @staticmethod
    async def _postgres(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                (length,) = struct.unpack("!I", await reader.readexactly(4))
                body = await reader.readexactly(length - 4)
                if struct.unpack("!I", body[:4])[0] in (80877103, 80877104):
                    writer.write(b"N")
                    await writer.drain()
                    continue
                fields = b"SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed\0\0"
                writer.write(b"E" + struct.pack("!I", len(fields) + 4) + fields)
                await writer.drain()
                return
        except asyncio.IncompleteReadError:
            return
        finally:
            writer.close()

    @staticmethod
    async def _never_answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await asyncio.sleep(120)
        writer.close()

    async def _stop(self) -> None:
        self._ssh.close()
        self._pg.close()
        self._silent.close()
        for runner in self._runners:
            await runner.cleanup()

    def close(self) -> None:
        asyncio.run_coroutine_threadsafe(self._stop(), self.loop).result(30)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(10)
        self._folder.cleanup()

    def ports(self) -> set[int]:
        return {
            self.https_401,
            self.https_403,
            self.https_200,
            self.http_401,
            self.http_403,
            self.ssh,
            self.pg,
            self.silent,
        }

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
            "tenant_id": "00000000-0000-0000-0000-000000000002",
            "known_hosts": f"[127.0.0.1]:{self.ssh} {key}\n[up.test]:{self.ssh} {key}",
            # pfSense signs in with a key only; the stand-in refuses every login.
            "ssh_private_key": self.client_key.export_private_key().decode(),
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


@pytest.fixture(scope="module")
def stand_ins() -> Iterator[_StandIns]:
    systems = _StandIns()
    yield systems
    systems.close()


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("TARGETS_PROBE_REASON", raising=False)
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


def _secret_read_error(case: str) -> Exception | None:
    """The error MEHO's own secret read raises in a ``secret-read`` case, else ``None``."""
    return {
        "secret-read": _MadeUpStoreError("made-up store failure"),
        "secret-read-timeout": TimeoutError("made-up store timeout"),
        "secret-read-oserror": OSError("made-up store failure"),
        "secret-read-connectionerror": ConnectionError("made-up store failure"),
        "secret-read-valueerror": ValueError("made-up store failure"),
        "secret-read-runtimeerror": RuntimeError("made-up store failure"),
        "secret-read-httpx-connect": httpx.ConnectError("made-up store failure"),
    }.get(case)


class _Store:
    """A made-up credential store: a login, or an error at the read step."""

    def __init__(self, systems: _StandIns, *, error: Exception | None) -> None:
        self._systems = systems
        self._error = error
        self.reads = 0

    async def load_secret_data(
        self, secret_ref: str, operator: Any, *, target_name: str, mount: str
    ) -> dict[str, object]:
        self.reads += 1
        if self._error is not None:
            raise self._error
        return self._systems.secret()


_GUID_SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
_GUID_TENANT = "00000000-0000-0000-0000-000000000002"
_TARGET_SETTINGS: dict[str, dict[str, Any]] = {
    "azure": {
        "host": "management.azure.com",
        "port": None,
        "extras": {"subscription_id": _GUID_SUBSCRIPTION, "tenant_id": _GUID_TENANT},
    },
    "entra": {"host": "graph.microsoft.com", "port": None, "extras": {"tenant_id": _GUID_TENANT}},
    "gcloud": {
        "extras": {
            "gcp_project": "example-project",
            "gcp_impersonate_sa": "probe@example-project.iam.gserviceaccount.com",
        }
    },
}


def _port(product: str, case: str, systems: _StandIns) -> int | None:
    kind = _transport_kind(product)
    if kind == "ssh":
        return systems.ssh
    if kind == "k8s":
        return {"401": systems.https_401, "403": systems.https_403}.get(case, systems.https_200)
    if kind == "postgres":
        return systems.silent if case == "timeout" else systems.pg
    if kind in ("mssql", "mongodb"):
        return systems.silent
    return 443


def _setup(monkeypatch: pytest.MonkeyPatch, systems: _StandIns, product: str, case: str) -> _Store:
    cls = _KINDS[product]
    store = _Store(systems, error=_secret_read_error(case))
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", store)
    answers = {
        "refused": [ipaddress.ip_address("10.20.30.40")],
        "no-address": [],
    }.get(case, [ipaddress.ip_address("127.0.0.1")])
    monkeypatch.setenv("MEHO_TARGET_SSRF_ALLOWLIST", "127.0.0.0/8")
    monkeypatch.setattr(
        "meho_backplane.targets.ssrf_guard._resolve_addrs", lambda _h: list(answers)
    )
    monkeypatch.setattr(dial_guard, "_unresolved", _REAL_UNRESOLVED)
    monkeypatch.setattr(mssql_session, "DEFAULT_LOGIN_TIMEOUT_S", 2)
    vault_port = {"401": systems.http_401, "403": systems.http_403}.get(case, systems.http_403)
    monkeypatch.setattr(
        "meho_backplane.connectors.vault.connector.get_settings",
        lambda: SimpleNamespace(
            vault_addr=f"http://127.0.0.1:{vault_port}",
            vault_namespace=None,
            vault_timeout_seconds=3,
        ),
    )

    async def _transport(self: Any, request: httpx.Request) -> httpx.Response:
        if case == "401":
            return httpx.Response(401, json={"message": "made-up"}, request=request)
        if case == "403":
            return httpx.Response(403, json={"message": "made-up"}, request=request)
        if case == "tls":
            try:
                raise ssl.SSLCertVerificationError(1, "certificate verify failed")
            except ssl.SSLError as exc:
                raise httpx.ConnectError("certificate verify failed", request=request) from exc
        if case == "timeout":
            raise httpx.ConnectTimeout("timed out", request=request)
        return httpx.Response(200, json={}, request=request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _transport)
    if case == "success":

        async def _works(self: Any, target: Any, operator: Any = None) -> FingerprintResult:
            return FingerprintResult(
                vendor="example",
                product=product,
                version="2.0.0",
                reachable=True,
                probed_at=dt.datetime(2026, 12, 3, tzinfo=dt.UTC),
                probe_method="stub",
            )

        monkeypatch.setattr(cls, "fingerprint", _works)
    if case == "raises":

        async def _raises(self: Any, target: Any, operator: Any = None) -> FingerprintResult:
            raise ConnectionError("made-up connection failure")

        monkeypatch.setattr(cls, "fingerprint", _raises)
    return store


async def _target(product: str, case: str, systems: _StandIns, side: str) -> TargetORM:
    settings: dict[str, Any] = {
        "host": "up.test",
        "port": _port(product, case, systems),
        "verify_tls": case == "tls",
        "extras": {"app_id": "meho", "managed_realm": "example"},
        **_TARGET_SETTINGS.get(product, {}),
    }
    if product in ("azure", "entra"):
        settings["verify_tls"] = True
    return await _insert_target(
        tenant_id=_TENANT_ID,
        name=f"{side}-{product}-{case}",
        product=product,
        secret_ref="made-up:tenants/x/t",
        fingerprint=dict(_GOOD),
        **settings,
    )


def _clean(text: str, systems: _StandIns) -> str:
    for port in systems.ports():
        text = text.replace(str(port), "<port>")
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<uuid>", text)
    return re.sub(r"/[^\s'\"]*probe-release-[^\s'\"]*", "<tmp>", text)


def _record_shape(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if record is None:
        return None
    shape = {k: v for k, v in record.items() if k not in ("probed_at", "extras")}
    shape["extras_keys"] = sorted((record.get("extras") or {}).keys())
    shape["keys"] = sorted(record.keys())
    return shape


async def _rest(name: str, systems: _StandIns) -> dict[str, Any]:
    operator = Operator(
        sub="release-compare",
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
        return {
            "status": exc.status_code,
            "body": json.loads(_clean(json.dumps({"detail": exc.detail}, default=str), systems)),
        }
    if isinstance(answer, JSONResponse):
        return {
            "status": answer.status_code,
            "body": json.loads(_clean(answer.body.decode(), systems)),
        }
    body = answer.model_dump(mode="json")
    body.pop("probed_at", None)
    return {"status": 200, "body": json.loads(_clean(json.dumps(body), systems))}


async def _operation(name: str, systems: _StandIns) -> dict[str, Any]:
    operator = Operator(
        sub="release-compare-agent",
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
        # ``targets.probe`` is ``caution``: a person in the web console runs it at once.
        web_session=True,
    )
    answer = await call_operation(
        operator,
        {
            "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
            "op_id": TARGETS_PROBE_OP_ID,
            "params": {"name": name},
        },
    )
    result = answer.get("result")
    if isinstance(result, dict):
        result = {k: v for k, v in result.items() if k not in ("probed_at", "target_id")}
    extras = answer.get("extras") or {}
    shape = {
        "status": answer.get("status"),
        "result": result,
        "error_code": extras.get("error_code"),
        "exception_class": extras.get("exception_class"),
        "exception_message": extras.get("exception_message"),
    }
    return json.loads(_clean(json.dumps(shape, default=str), systems))


async def _stored(name: str) -> dict[str, Any] | None:
    from sqlalchemy import select

    async with get_sessionmaker()() as session:
        row = (await session.execute(select(TargetORM).where(TargetORM.name == name))).scalar_one()
    return row.fingerprint


def _load_release() -> dict[str, Any]:
    if _RECORD:
        return {}
    return json.loads(_FIXTURE.read_text(encoding="utf-8"))


_RELEASE = _load_release()
_RECORDED: dict[str, Any] = {}


def _params() -> list[Any]:
    return [
        pytest.param(product, case, id=f"{product}-{case}")
        for product in sorted(_KINDS)
        for case in _CASES
        if (product, case) not in _NOT_RUN
    ]


@pytest.mark.parametrize(("product", "case"), _params())
async def test_with_the_switch_off_the_probe_answers_as_release_0_49_0(
    monkeypatch: pytest.MonkeyPatch, stand_ins: _StandIns, product: str, case: str
) -> None:
    store = _setup(monkeypatch, stand_ins, product, case)
    rest_row = await _target(product, case, stand_ins, "rest")
    op_row = await _target(product, case, stand_ins, "op")
    rest = await asyncio.wait_for(_rest(rest_row.name, stand_ins), 60)
    operation = await asyncio.wait_for(_operation(op_row.name, stand_ins), 60)
    stored_after_rest = await _stored(rest_row.name)
    observed = {
        "rest": rest,
        "operation": operation,
        "stored_after_rest": _record_shape(stored_after_rest),
        "stored_after_operation": _record_shape(await _stored(op_row.name)),
        "secret_read": store.reads > 0,
    }
    key = f"{product}/{case}"
    if _RECORD:
        _RECORDED[key] = observed
        _write_record()
        return
    release = _normal(_RELEASE[key])
    observed = _normal(observed)
    stored = json.loads(_clean(json.dumps(stored_after_rest, default=str), stand_ins))
    _assert_stored_extras(key, _normal(stored), observed["rest"])
    if case.startswith("secret-read"):
        _assert_secret_read_case(product, key, observed, release)
        return
    if key in _FAILS_CLOSED_SINCE_RELEASE:
        # Differs on purpose: the release answered "reachable"; this tree
        # answers the kind's own "not reachable" answer.
        assert release["rest"]["body"]["reachable"] is True, key
        release = _not_reachable(product, case)
    assert observed["rest"]["status"] == release["rest"]["status"], key
    assert _without_allowed(observed["rest"]["body"]) == _without_allowed(
        release["rest"]["body"]
    ), key
    assert observed["operation"] == release["operation"], key
    for side in ("stored_after_rest", "stored_after_operation"):
        _assert_stored(key, observed[side], release[side])


#: The kinds whose probe reads no secret of the target, so MEHO's own secret
#: read cannot fail in their probe (30 cases: 5 kinds times the 6 errors).
_READS_NO_SECRET: frozenset[str] = frozenset({"argocd", "loki", "phpipam", "tempo", "vault"})


def _assert_secret_read_case(
    product: str, key: str, observed: dict[str, Any], release: dict[str, Any]
) -> None:
    """MEHO's own secret read failed: as the release, with no other difference."""
    if not release["secret_read"]:
        # The kind read no secret: the error could not happen; compare as usual.
        assert product in _READS_NO_SECRET, key
        assert not observed["secret_read"], key
        assert observed["rest"]["status"] == release["rest"]["status"], key
        assert _without_allowed(observed["rest"]["body"]) == _without_allowed(
            release["rest"]["body"]
        ), key
        assert observed["operation"] == release["operation"], key
        for side in ("stored_after_rest", "stored_after_operation"):
            _assert_stored(key, observed[side], release[side])
        return
    assert product not in _READS_NO_SECRET, key
    kept = (release["stored_after_rest"] or {}).get("probe_method") == "an earlier probe"
    if kept and key not in _CAUGHT_WITH_A_MARK:
        # Differs on purpose, and only here: the connector let an error of a
        # secret read at the store out of the probe. The release answered it
        # with the store's text. The status and the error class stay those of
        # the release; only the message differs: MEHO's fixed message in place
        # of the store's text (_with_fixed_message changes nothing else).
        assert observed["rest"]["status"] == release["rest"]["status"], key
        assert (
            observed["rest"]["body"]["detail"]["exception_class"]
            == (release["rest"]["body"]["detail"]["exception_class"])
        ), key
    # A case of the table: the recorded answer, with the fixed message as the
    # error's message. Else the kind's catch returns its own result: the
    # expected answer is the kind's let-out answer (:func:`_let_out`), with the
    # fixed message, and the record is kept.
    expected = _with_fixed_message(release) if kept else _let_out(product, key.split("/", 1)[1])
    # The operation answer cuts a long error text; the cut part must match.
    ours = observed["operation"].pop("exception_message")
    theirs = expected["operation"].pop("exception_message")
    assert theirs.startswith(ours.removesuffix("...<truncated>")), key
    assert observed == expected, key


#: The message of a secret read error that the connector caught.
_SECRET_READ_CAUGHT = "MEHO could not read the secret of the target from the secret store."

#: The cases of the compare table whose kind catches a failed secret read with a
#: catch marked ``released_as_error``. The reason for each case:
_CAUGHT_WITH_A_MARK: dict[str, str] = {
    "k8s/secret-read-timeout": "the answer of a caught secret read is the fixed message",
    "k8s/secret-read-oserror": "the answer of a caught secret read is the fixed message",
    "k8s/secret-read-connectionerror": "the answer of a caught secret read is the fixed message",
    "harbor/secret-read-valueerror": "the answer of a caught secret read is the fixed message",
}


def _with_fixed_message(answers: dict[str, Any]) -> dict[str, Any]:
    """*answers* with the fixed message as the error's message."""
    text = json.dumps(answers)
    for old in ("made-up store failure", "made-up store timeout"):
        text = text.replace(old, _SECRET_READ_CAUGHT)
    changed: dict[str, Any] = json.loads(text)
    return changed


def _let_out(product: str, case: str) -> dict[str, Any]:
    """The release's answers for *product* when the error of *case* left its probe.

    The release's ``secret-read`` case of the kind (an error class no
    connector catches) with the class name and the target names of *case*.
    The error's text is the fixed message MEHO gives for a secret read error
    that the connector caught: no text of the store's error.
    """
    base = _RELEASE[f"{product}/secret-read"]
    assert (base["stored_after_rest"] or {}).get("probe_method") == "an earlier probe", product
    error = _secret_read_error(case)
    assert error is not None, case
    text = json.dumps(base)
    for old, new in (
        ("_MadeUpStoreError", type(error).__name__),
        ("made-up store failure", _SECRET_READ_CAUGHT),
        (f"-{product}-secret-read", f"-{product}-{case}"),
    ):
        text = text.replace(old, new)
    expected: dict[str, Any] = _normal(json.loads(text))
    return expected


#: The cases where the release answered "reachable" to an answer that is not
#: the product's own, and this tree fails closed. The reason for each case:
_FAILS_CLOSED_SINCE_RELEASE: dict[str, str] = {
    "prometheus/no-address": (
        "the stand-in answers 200 with an empty body, which is not a Prometheus "
        "success envelope; the release counted it as a working Prometheus"
    ),
}


def _not_reachable(product: str, case: str) -> dict[str, Any]:
    """The release's "not reachable" answers for *product*, with the target names of *case*.

    The release's ``401`` case of the kind: the probe reached the system
    and the kind answered "not reachable", with the error in ``extras.error``.
    """
    base = _RELEASE[f"{product}/401"]
    assert base["rest"]["body"]["reachable"] is False, product
    text = json.dumps(base).replace(f"-{product}-401", f"-{product}-{case}")
    expected: dict[str, Any] = _normal(json.loads(text))
    return expected


def _without_allowed(body: Any) -> Any:
    """An answer with the ``extras`` fields that :data:`_ALLOWED` masks masked."""
    if not isinstance(body, dict):
        return body
    body = dict(body)
    extras = body.get("extras")
    if isinstance(extras, dict):
        masked = {e.masked_extra for e in _ALLOWED.values() if e.masked_extra is not None}
        body["extras"] = {k: "<masked>" if k in masked else v for k, v in extras.items()}
    return body


def _assert_only_added(
    key: str, ours: dict[str, Any], release: dict[str, Any], added: frozenset[str]
) -> None:
    """*ours* is the release's record plus, at most, the fields *added*."""
    extra = set(ours["keys"]) - set(release["keys"])
    assert extra <= added, (key, extra - added)
    trimmed = {k: v for k, v in ours.items() if k not in added and k != "keys"}
    trimmed["keys"] = sorted(set(ours["keys"]) - added)
    assert trimmed == release, key


def _assert_stored_extras(key: str, stored: dict[str, Any] | None, rest: dict[str, Any]) -> None:
    """The stored ``extras`` are those of the REST answer, but for :data:`_ALLOWED`.

    The release record holds only the names of ``extras``. Their values are
    in the REST answer of the same probe, which is compared to the release.
    """
    if stored is None or rest["status"] != 200:
        return
    ours = _without_allowed({"extras": stored.get("extras")})
    assert ours == _without_allowed({"extras": rest["body"].get("extras")}), key


def _assert_stored(key: str, ours: dict[str, Any] | None, release: dict[str, Any] | None) -> None:
    if ours == release:
        return
    assert ours is not None and release is not None, key
    if release.get("reachable") is True and release.get("probe_method") == "an earlier probe":
        # The release kept the good record and answered an error: so must this
        # tree with the switch off, exactly. The records differ here.
        pytest.fail(
            f"{key}: release 0.49.0 kept the stored record and answered an error, "
            f"but this tree changed the stored record: {ours!r} (release: {release!r})"
        )
    _assert_only_added(key, ours, release, _added_fields())


#: A made-up stored record, in the shape of :func:`_record_shape`. The tests
#: of the compare itself hold their own records, so they do not need the
#: release recording and pass also while it is made.
_MADE_UP_RECORD: dict[str, Any] = {
    "build": None,
    "edition": None,
    "extras_keys": ["ready"],
    "keys": ["build", "edition", "extras", "probe_method", "probed_at", "product", "reachable"],
    "probe_method": "stub",
    "product": "example",
    "reachable": True,
}
#: A made-up REST answer of a probe that worked, with an ``extras`` value.
_MADE_UP_ANSWER: dict[str, Any] = {
    "status": 200,
    "body": {"product": "example", "reachable": True, "extras": {"ready": False}},
}
#: A made-up REST answer of a failed probe, with its ``extras.error``.
_MADE_UP_FAILED_ANSWER: dict[str, Any] = {
    "status": 200,
    "body": {"product": "example", "reachable": False, "extras": {"error": "MadeUpError"}},
}


def test_an_entry_taken_out_of_the_closed_list_no_longer_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The compare lets a difference through only while :data:`_ALLOWED` names it."""
    release = _MADE_UP_RECORD
    with_reason = {**release, "reason": "other", "keys": sorted([*release["keys"], "reason"])}
    text = "target host name does not resolve: a made-up name"
    _assert_stored("made-up/success", with_reason, release)
    assert _normal(text) != text
    assert _without_allowed({"extras": {"error": "A"}}) == _without_allowed(
        {"extras": {"error": "B"}}
    )
    for name in ("reason", "address-rule-text", "extras.error"):
        monkeypatch.setattr(
            f"{__name__}._ALLOWED", {k: v for k, v in _ALLOWED.items() if k != name}
        )
        if name == "reason":
            with pytest.raises(AssertionError):
                _assert_stored("made-up/success", with_reason, release)
        elif name == "address-rule-text":
            assert _normal(text) == text
        else:
            assert _without_allowed({"extras": {"error": "A"}}) != _without_allowed(
                {"extras": {"error": "B"}}
            )
        monkeypatch.undo()


def test_a_stored_record_without_a_field_of_the_release_fails() -> None:
    """A field of the release's record that this tree no longer stores fails."""
    release = _MADE_UP_RECORD
    ours = {**release, "keys": [k for k in release["keys"] if k != "probed_at"]}
    with pytest.raises(AssertionError):
        _assert_stored("made-up/success", ours, release)


def test_a_stored_extras_value_that_is_not_the_answer_fails() -> None:
    """A stored ``extras`` value other than the answer's fails, unless it is masked."""
    rest = _MADE_UP_ANSWER
    _assert_stored_extras("made-up/success", rest["body"], rest)
    changed = {**rest["body"], "extras": {**rest["body"]["extras"], "ready": True}}
    with pytest.raises(AssertionError):
        _assert_stored_extras("made-up/success", changed, rest)
    failed = _MADE_UP_FAILED_ANSWER
    masked = {**failed["body"], "extras": {"error": "another text"}}
    _assert_stored_extras("made-up/401", masked, failed)


def test_a_case_that_fails_closed_since_the_release_answers_not_reachable() -> None:
    """Each entry is a run case the release answered "reachable", and only that."""
    if _RECORD:
        return  # Nothing to check while the release's answers are recorded.
    for key in _FAILS_CLOSED_SINCE_RELEASE:
        product, case = key.split("/", 1)
        assert (product, case) not in _NOT_RUN, key
        assert _RELEASE[key]["rest"]["body"]["reachable"] is True, key
        expected = _not_reachable(product, case)
        assert expected["rest"]["body"]["reachable"] is False, key
        assert expected["operation"]["result"]["reachable"] is False, key
        assert expected["operation"]["result"]["name"] == f"op-{product}-{case}", key
        assert f"-{product}-401" not in json.dumps(expected), key
        # A "reachable" answer, as the release gave, does not pass the compare.
        release_body = _without_allowed(_normal(_RELEASE[key])["rest"]["body"])
        assert release_body != _without_allowed(expected["rest"]["body"]), key


async def test_with_the_switch_on_a_kubernetes_403_answers_with_its_reason(
    monkeypatch: pytest.MonkeyPatch, stand_ins: _StandIns
) -> None:
    """The same 403 from the Kubernetes read: with the switch on, the new answer."""
    monkeypatch.setenv("TARGETS_PROBE_REASON", "true")
    _setup(monkeypatch, stand_ins, "k8s", "403")
    rest_row = await _target("k8s", "403", stand_ins, "rest-on")
    op_row = await _target("k8s", "403", stand_ins, "op-on")
    rest = await asyncio.wait_for(_rest(rest_row.name, stand_ins), 60)
    operation = await asyncio.wait_for(_operation(op_row.name, stand_ins), 60)
    assert rest["status"] == 200
    assert (rest["body"]["reachable"], rest["body"]["reason"]) == (False, "access_denied")
    assert operation["status"] == "ok"
    assert operation["result"]["reason"] == "access_denied"
    for name in (rest_row.name, op_row.name):
        stored = await _stored(name)
        assert stored is not None
        assert (stored["reachable"], stored["reason"]) == (False, "access_denied")


#: The healthy version lines this repo's code and tests know.
_HEALTHY_BIND_BANNERS = (
    "BIND 9.18.24-1+deb12u2-Debian (Extended Support Version) <id:>",
    "BIND 9.16.50-Debian (Extended Support Version) <id:>",
    "BIND 9.18.28-rh (Extended Support Version)",
    "BIND 9.20.4-1+deb13u1-Debian (Stable Release)",
    "BIND\t9.18.0\t(release)",
    "BIND 9.18.24-Debian",
    # One line per release label of the closed list.
    "BIND 9.18.24-1+deb12u2-Debian (Extended Support Version)",
    "BIND 9.20.4-1+deb13u1-Debian (Stable Release)",
    "BIND 9.21.1-Debian (Development Release) <id:>",
    "BIND 9.18.0 (release)",
    "BIND 9.11.4-P2-RedHat-9.11.4-26.P2.el7_9.16 (Extended Support Version) <id:7107deb>",
)
_HEALTHY_PFSENSE_LINES = (
    "2.7.2-RELEASE (amd64)\nbuilt on Fri Jan 12 18:00:00 UTC 2024\nFreeBSD 14.1-RELEASE-p5 #1",
    "2.6.0-RELEASE (amd64)\nbuilt on Wed Jan 26 09:21:49 UTC 2022\nFreeBSD 12.3-STABLE",
    "2.7.2-RELEASE",
    "2.8.1-RELEASE (amd64)\n",
    # One line per architecture of the closed list.
    "2.7.2-RELEASE (amd64)",
    "2.7.2-RELEASE (arm64)",
    "2.7.2-RELEASE (aarch64)",
    "2.7.2-RELEASE (armv7)",
    "2.7.2-RELEASE (i386)",
)


def _bind9_fingerprint(banner: str) -> dict[str, Any]:
    """The version and build the BIND probe stores for *banner* (``named -v``)."""
    from unittest.mock import MagicMock, patch

    from meho_backplane.connectors.bind9.connector import Bind9Connector

    def _process(stdout: str) -> Any:
        proc = MagicMock()
        proc.stdout = stdout
        proc.exit_status = 0
        return proc

    answers = {"named -v": banner, "cat /etc/os-release": "ID=debian\nVERSION_ID=12\n"}

    async def _run(self: Any, target: Any, command: str, **_kwargs: Any) -> Any:
        return _process(answers.get(command, ""))

    connector = Bind9Connector()
    target = SimpleNamespace(
        id=uuid.uuid4(),
        tenant_id=_TENANT_ID,
        name="t",
        host="up.test",
        port=22,
        secret_ref="tenants/x/t",
        auth_model="shared_service_account",
        extras={},
    )
    # patch.object removes the attribute again: the class inherits _run_command
    # from SshConnector, and a copy left on Bind9Connector hides later patches.
    with patch.object(Bind9Connector, "_run_command", _run):
        fp = asyncio.run(connector.fingerprint(target))
    return {"version": fp.version, "build": fp.build}


def test_a_healthy_version_line_gives_the_release_version() -> None:
    """BIND and pfSense: a healthy target gets the same version and build as on 0.49.0."""
    from meho_backplane.connectors.bind9.connector import parse_named_version
    from meho_backplane.connectors.pfsense.connector import parse_pfsense_version

    observed = {
        **{f"parse/bind9/{i}": parse_named_version(b) for i, b in enumerate(_HEALTHY_BIND_BANNERS)},
        **{
            f"parse/pfsense/{i}": parse_pfsense_version(c)
            for i, c in enumerate(_HEALTHY_PFSENSE_LINES)
        },
        # The stored version and build of the BIND probe for the same lines.
        **{f"probe/bind9/{i}": _bind9_fingerprint(b) for i, b in enumerate(_HEALTHY_BIND_BANNERS)},
    }
    if _RECORD:
        _RECORDED.update(observed)
        _write_record()
        return
    for key, value in observed.items():
        assert _plain(value) == _RELEASE[key], key


def test_the_bind9_probe_helper_leaves_no_method_on_the_connector_class() -> None:
    """The helper's patch is gone after it runs, so a patch on SshConnector reaches Bind9."""
    from meho_backplane.connectors.bind9.connector import Bind9Connector

    assert "_run_command" not in Bind9Connector.__dict__
    _bind9_fingerprint(_HEALTHY_BIND_BANNERS[0])
    assert "_run_command" not in Bind9Connector.__dict__
    assert Bind9Connector._run_command is SshConnector._run_command


def test_the_release_answers_pass_the_new_response_schema() -> None:
    """``reason`` and ``refusal`` are optional; every 200 answer of 0.49.0 fits the schema."""
    if _RECORD:
        return  # Nothing to check while the release's answers are recorded.
    from jsonschema import Draft202012Validator

    schema = FingerprintResult.model_json_schema(mode="serialization")
    assert {"reason", "refusal"} <= set(schema["properties"])
    assert not {"reason", "refusal"} & set(schema.get("required", []))
    validator = Draft202012Validator(schema)
    checked = 0
    for key, entry in _RELEASE.items():
        if key.startswith(("parse/", "probe/")) or entry["rest"]["status"] != 200:
            continue
        body = {**entry["rest"]["body"], "probed_at": "2026-12-03T00:00:00Z"}
        assert list(validator.iter_errors(body)) == [], key
        FingerprintResult.model_validate(body)
        checked += 1
    assert checked > 0


@pytest.mark.parametrize("switch", ["false", "true"])
async def test_a_kubernetes_secret_read_timeout_keeps_the_record_in_both_switch_states(
    monkeypatch: pytest.MonkeyPatch, stand_ins: _StandIns, switch: str
) -> None:
    """MEHO's own secret read times out before Kubernetes is called: as the release."""
    monkeypatch.setenv("TARGETS_PROBE_REASON", switch)
    _setup(monkeypatch, stand_ins, "k8s", "secret-read-timeout")
    rest_row = await _target("k8s", "secret-read-timeout", stand_ins, f"rest-{switch}")
    op_row = await _target("k8s", "secret-read-timeout", stand_ins, f"op-{switch}")
    rest = await asyncio.wait_for(_rest(rest_row.name, stand_ins), 60)
    operation = await asyncio.wait_for(_operation(op_row.name, stand_ins), 60)
    assert rest["status"] == 500
    assert rest["body"]["detail"]["error"] == "fingerprint_failed"
    assert rest["body"]["detail"]["exception_class"] == "TimeoutError"
    assert operation["status"] == "error"
    for name in (rest_row.name, op_row.name):
        assert await _stored(name) == _GOOD, name
