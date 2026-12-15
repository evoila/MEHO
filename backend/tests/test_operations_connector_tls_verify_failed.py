# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the ``connector_tls_verify_failed`` dispatch error.

Initiative #1774 T3 (#1782) acceptance criteria:

* A dispatch whose TLS verification fails (an :exc:`httpx.ConnectError`
  whose ``__cause__`` is an :exc:`ssl.SSLCertVerificationError`) returns a
  structured ``connector_tls_verify_failed`` :class:`OperationResult` --
  NOT the bare ``connector_error: ConnectError`` that discarded the SSL
  cause, leaving the operator with ``[SSL: CERTIFICATE_VERIFY_FAILED]``
  and no guidance. The ``error`` names the **host** + **both**
  remediations (the secure ``SSL_CERT_FILE`` / CA-bundle path and the
  ``verify_tls=false`` audited last resort); ``extras`` carries
  ``error_code='connector_tls_verify_failed'``, ``host``, the raw SSL
  string preserved in ``exception_message`` (capped ~256).
* A non-SSL :exc:`httpx.ConnectError` (DNS failure, connection refused,
  connect timeout) still returns ``connector_error`` -- never
  mislabelled as a TLS fault.
* The ``CERTIFICATE_VERIFY_FAILED`` substring fallback classifies a
  TLS-verify failure even when the ``__cause__`` chain is empty.
* The new arm calls :func:`audit_safe` with
  ``result_status='error'`` before returning (always-audit + never-raises
  contract): an audit row lands.
* #1649's 403/422 ``HTTPStatusError`` arm is not regressed (a
  ``ConnectError`` and an ``HTTPStatusError`` are disjoint).

The builder-shape tests mirror the #1649
``test_operations_connector_http_403`` discipline
(``docs/codebase/error-message-shape.md``): stable code, diagnostic human
message naming the host with a remediation imperative + doc reference,
structured ``extras`` payload.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import ssl
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import httpcore
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.registry import (
    clear_registry,
    register_connector_v2,
)
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._errors import result_connector_tls_verify_failed
from meho_backplane.operations._tls_other_host import (
    _is_store_host,
    _verify_code,
    _verify_reason,
)
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts

# ---------------------------------------------------------------------------
# Settings / isolation fixtures (the sibling dispatcher-test pattern)
# ---------------------------------------------------------------------------

_TENANT: UUID = UUID("00000000-0000-0000-0000-0000000017ec")

#: The raw message httpx surfaces on a self-signed cert-chain failure.
_SSL_VERIFY_MESSAGE: str = (
    "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
    "self-signed certificate in certificate chain (_ssl.c:1010)"
)


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires for this module."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    """Reset dispatcher caches + connector registry around every test."""
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so descriptor inserts don't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Yield an :class:`AsyncSession` against the autouse-migrated engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _make_operator(*, sub: str = "op-conn-tls") -> Operator:
    """Construct an :class:`Operator` directly -- no JWT round-trip."""
    return Operator(
        sub=sub,
        name="Connector-TLS Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
    )


class _FakeFingerprint:
    """Duck-typed fingerprint for resolver lookups."""

    def __init__(self, version: str | None = None) -> None:
        self.version = version


class _FakeTarget:
    """Minimal target shape the resolver / dispatcher / connectors read."""

    def __init__(
        self,
        *,
        product: str = "vcfops",
        version: str | None = "9",
        name: str = "vrli-lab",
        host: str = "vrli.lab.internal",
        port: int = 443,
        auth_model: str | None = "shared_service_account",
    ) -> None:
        self.product = product
        self.fingerprint = _FakeFingerprint(version=version)
        self.preferred_impl_id: str | None = None
        self.id: UUID = uuid.uuid4()
        self.name = name
        self.host = host
        self.port = port
        self.auth_model = auth_model
        self.secret_ref: str | None = None


def _make_tls_verify_connect_error(message: str = _SSL_VERIFY_MESSAGE) -> httpx.ConnectError:
    """Build a :exc:`httpx.ConnectError` chained from an SSL verify error.

    Reproduces the production shape (verified against httpx 0.28.1): the
    transport raises :exc:`httpx.ConnectError` ``from`` the underlying
    :exc:`ssl.SSLCertVerificationError`, so ``conn_exc.__cause__`` is the
    ssl error the dispatcher's ``isinstance`` narrowing keys on.
    """
    try:
        try:
            raise ssl.SSLCertVerificationError(1, message)
        except ssl.SSLCertVerificationError as ssl_exc:
            raise httpx.ConnectError(message) from ssl_exc
    except httpx.ConnectError as conn_exc:
        return conn_exc
    raise AssertionError("ConnectError was not produced")  # pragma: no cover


class _TlsVerifyFailConnector(HttpConnector):
    """Connector whose transport raises a TLS-verify ``ConnectError``.

    The self-signed / internal-CA appliance case (Initiative #1774): the
    socket opens, the host answers, only cert-chain verification fails.
    Overrides ``_request_json`` / ``_post_json`` to raise the same chained
    ``ConnectError`` the real :class:`HttpConnector` surfaces once
    ``_retryable`` exhausts its retries, so the test needs no live TLS.
    """

    product = "vcfops"
    accepts_ingested_operations = True
    version = "9"
    impl_id = "vcfops-rest"
    supported_version_range = ">=9,<10"
    priority = 1

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise _make_tls_verify_connect_error()

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise _make_tls_verify_connect_error()

    async def fingerprint(  # type: ignore[override]
        self,
        target: Any,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError


class _ConnRefusedConnector(_TlsVerifyFailConnector):
    """Same shape but raises a non-SSL ``ConnectError`` (connection refused).

    Pins the narrowing boundary: a DNS / refused / timeout ``ConnectError``
    matches neither the ``__cause__`` ``isinstance`` nor the
    ``CERTIFICATE_VERIFY_FAILED`` substring, so it MUST fall through to the
    generic ``connector_error`` -- never mislabelled TLS.
    """

    impl_id = "vcfops-rest-refused"

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise httpx.ConnectError("[Errno 111] Connection refused")

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise httpx.ConnectError("[Errno 111] Connection refused")


class _TransportFailConnector(_TlsVerifyFailConnector):
    """A connector that reaches the new non-ConnectError transport arms."""

    impl_id = "vcfops-rest-transport"
    transport_error: type[httpx.TransportError] = httpx.NetworkError

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        request = httpx.Request("GET", "https://upstream.test/version")
        request.extensions["timeout"] = {
            "connect": 5.0,
            "read": 30.0,
            "write": 30.0,
            "pool": 5.0,
        }
        raise self.transport_error("transport fault", request=request)


class _ReadTimeoutConnector(_TransportFailConnector):
    impl_id = "vcfops-rest-read-timeout"
    transport_error = httpx.ReadTimeout


class _ConnectTimeoutConnector(_TransportFailConnector):
    impl_id = "vcfops-rest-connect-timeout"
    transport_error = httpx.ConnectTimeout


class _NetworkErrorConnector(_TransportFailConnector):
    impl_id = "vcfops-rest-network-error"
    transport_error = httpx.NetworkError


async def _insert_ingested_descriptor(
    *,
    session: AsyncSession,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    embedding: list[float],
    method: str = "GET",
    path: str = "/version",
    safety_level: str = "safe",
) -> None:
    """Seed one enabled ``source_kind='ingested'`` descriptor row."""
    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        source_kind="ingested",
        method=method,
        path=path,
        handler_ref=None,
        summary="Get version.",
        description="Ingested read test op.",
        tags=[],
        parameter_schema={"type": "object", "properties": {}},
        response_schema=None,
        llm_instructions=None,
        safety_level=safety_level,
        requires_approval=False,
        is_enabled=True,
        embedding=embedding,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts(method),
    )
    session.add(descriptor)
    await session.commit()


# ---------------------------------------------------------------------------
# Builder shape (docs/codebase/error-message-shape.md / #1141 convention)
# ---------------------------------------------------------------------------


def test_result_connector_tls_verify_failed_shape() -> None:
    """Code, host, all three remediations, raw SSL string, doc reference."""
    exc = _make_tls_verify_connect_error()
    out = result_connector_tls_verify_failed(
        "GET:/version", exc, _FakeTarget(host="vrli.lab.internal"), duration_ms=1.0
    )

    assert out.status == "error"
    assert out.error is not None
    assert out.error.startswith("connector_tls_verify_failed:")
    # Names the host.
    assert "vrli.lab.internal" in out.error
    # Names ALL THREE remediations: the global secure path, the per-target
    # CA-pin (T5 #1784, the secure supersession), and the verify_tls=false
    # last resort with the MITM caveat.
    assert "SSL_CERT_FILE" in out.error
    assert "tls_ca_pin" in out.error
    assert "verify_tls=false" in out.error
    assert "man-in-the-middle" in out.error
    # The CA-pin is named *ahead of* the verify_tls=false last resort --
    # operators should reach for the secure pin before the insecure flag.
    assert out.error.index("tls_ca_pin") < out.error.index("verify_tls=false")
    # Doc reference.
    assert "docs/codebase/error-message-shape.md" in out.error

    extras = out.extras
    assert extras["error_code"] == "connector_tls_verify_failed"
    assert extras["host"] == "vrli.lab.internal"
    assert extras["exception_class"] == "ConnectError"
    # Raw SSL string preserved verbatim (it fits under the cap).
    assert extras["exception_message"] == _SSL_VERIFY_MESSAGE
    assert "CERTIFICATE_VERIFY_FAILED" in extras["exception_message"]
    assert "SSL_CERT_FILE" in extras["remediation_secure"]
    assert "tls_ca_pin" in extras["remediation_ca_pin"]
    assert "verify_tls=false" in extras["remediation_last_resort"]


def test_result_connector_tls_verify_failed_caps_oversized_message() -> None:
    """An oversized raw SSL string is capped at ~256 chars in extras."""
    long_message = "[SSL: CERTIFICATE_VERIFY_FAILED] " + ("x" * 500)
    exc = httpx.ConnectError(long_message)
    out = result_connector_tls_verify_failed("GET:/version", exc, _FakeTarget(), duration_ms=0.5)
    captured = out.extras["exception_message"]
    assert captured.endswith("...<truncated>")
    assert len(captured) <= 256 + len("...<truncated>")


def test_result_connector_tls_verify_failed_missing_host_degrades_gracefully() -> None:
    """A target without ``.host`` yields a bare host label, never raises."""

    class _HostlessTarget:
        pass

    out = result_connector_tls_verify_failed(
        "GET:/version", httpx.ConnectError("boom"), _HostlessTarget(), duration_ms=1.0
    )
    assert out.extras["host"] == "the target host"
    assert "the target host" in (out.error or "")


# ---------------------------------------------------------------------------
# Dispatcher integration: the except httpx.ConnectError arm
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_tls_verify_failure_to_connector_tls_verify_failed(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """TLS-verify dispatch -> structured result + audit row.

    The dispatcher catches the connector's chained
    :exc:`httpx.ConnectError` (cause = :exc:`ssl.SSLCertVerificationError`)
    ahead of the generic ``except Exception`` and emits the structured
    shape naming the host + both remediations -- not the pre-#1782 bare
    ``connector_error: ConnectError`` that discarded the SSL cause.
    """
    register_connector_v2(
        product="vcfops",
        version="9",
        impl_id="vcfops-rest",
        cls=_TlsVerifyFailConnector,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest",
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-9",
        op_id="GET:/version",
        target=_FakeTarget(name="vrli-lab", host="vrli.lab.internal"),
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_tls_verify_failed:")
    # Host + both remediations in the operator-facing message.
    assert "vrli.lab.internal" in result.error
    assert "SSL_CERT_FILE" in result.error
    assert "verify_tls=false" in result.error
    assert result.extras["error_code"] == "connector_tls_verify_failed"
    assert result.extras["host"] == "vrli.lab.internal"
    assert "CERTIFICATE_VERIFY_FAILED" in result.extras["exception_message"]
    # NOT the pre-#1782 flattened shape.
    assert "connector_error" not in result.error
    assert result.extras["error_code"] != "connector_error"

    # The arm audited with result_status='error' before returning.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "GET:/version")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "error"


@pytest.mark.asyncio
async def test_dispatch_non_ssl_connect_error_preserves_connector_error(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A non-SSL ConnectError retains its established generic envelope.

    Narrowing boundary (#1782 AC): only TLS-verify failures are siphoned
    into ``connector_tls_verify_failed``; DNS / refused / timeout
    ``ConnectError``s fall through to the generic catch -- never
    mislabelled TLS.
    """
    register_connector_v2(
        product="vcfops",
        version="9",
        impl_id="vcfops-rest-refused",
        cls=_ConnRefusedConnector,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest-refused",
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-refused-9",
        op_id="GET:/version",
        target=_FakeTarget(name="vrli-lab", host="vrli.lab.internal"),
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_error:")
    assert result.extras["error_code"] == "connector_error"
    assert result.extras["exception_class"] == "ConnectError"
    # Did NOT get reclassified as the TLS shape.
    assert "connector_tls_verify_failed" not in result.error
    assert "host" not in result.extras
    assert "remediation_secure" not in result.extras


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("connector_cls", "impl_id", "exception_class", "phase", "configured_timeout"),
    [
        (_ReadTimeoutConnector, "vcfops-rest-read-timeout", "ReadTimeout", "read", 30.0),
        (_ConnectTimeoutConnector, "vcfops-rest-connect-timeout", "ConnectTimeout", "connect", 5.0),
        (_NetworkErrorConnector, "vcfops-rest-network-error", "NetworkError", "transport", None),
    ],
)
async def test_dispatch_transport_fault_returns_timeout_envelope_and_audits(
    connector_cls: type[_TransportFailConnector],
    impl_id: str,
    exception_class: str,
    phase: str,
    configured_timeout: float | None,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """Cover routing plus the established audit error contract."""
    register_connector_v2(
        product="vcfops",
        version="9",
        impl_id=impl_id,
        cls=connector_cls,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id=impl_id,
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id=f"{impl_id}-9",
        op_id="GET:/version",
        target=_FakeTarget(name="vrli-lab", host="vrli.lab.internal"),
        params={},
    )

    assert result.status == "error"
    assert result.error == f"connector_timeout: {exception_class}"
    assert result.extras["error_code"] == "connector_timeout"
    assert result.extras["exception_class"] == exception_class
    assert result.extras["phase"] == phase
    assert result.extras["configured_timeout"] == configured_timeout

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "GET:/version")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "error"
    assert rows[0].payload["error"]["error_code"] == "connector_timeout"


def test_substring_fallback_classifies_when_cause_chain_empty() -> None:
    """The ``CERTIFICATE_VERIFY_FAILED`` substring fallback fires sans ``__cause__``.

    Belt-and-suspenders for any future/edge httpx that surfaces the
    verify failure in the message but leaves ``__cause__`` empty -- the
    dispatcher's ``or "CERTIFICATE_VERIFY_FAILED" in str(...)`` branch
    must still classify it as TLS. Asserts the exact predicate the
    dispatcher arm evaluates.
    """
    conn_exc = httpx.ConnectError(_SSL_VERIFY_MESSAGE)
    assert conn_exc.__cause__ is None
    is_tls_verify_failure = isinstance(conn_exc.__cause__, ssl.SSLCertVerificationError) or (
        "CERTIFICATE_VERIFY_FAILED" in str(conn_exc)
    )
    assert is_tls_verify_failure is True

    # And the negative: a refused error matches neither limb.
    refused = httpx.ConnectError("[Errno 111] Connection refused")
    assert refused.__cause__ is None
    assert not (
        isinstance(refused.__cause__, ssl.SSLCertVerificationError)
        or ("CERTIFICATE_VERIFY_FAILED" in str(refused))
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("connector_cls", "impl_id", "safety_level", "uncertain"),
    [
        # A change: the request may have reached the vendor, so MEHO does not know (#5025).
        (_ReadTimeoutConnector, "vcfops-rest-read-timeout", "caution", True),
        # A change, but nothing was sent: a plain error.
        (_ConnectTimeoutConnector, "vcfops-rest-connect-timeout", "caution", False),
        # A read: a plain error.
        (_ReadTimeoutConnector, "vcfops-rest-read-timeout", "safe", False),
    ],
)
async def test_dispatch_timeout_of_a_change_is_uncertain_only_after_sending(
    connector_cls: type[_TransportFailConnector],
    impl_id: str,
    safety_level: str,
    uncertain: bool,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A read timeout on a change says "uncertain" and "do not retry"; the rest stay errors."""
    register_connector_v2(product="vcfops", version="9", impl_id=impl_id, cls=connector_cls)
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id=impl_id,
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
        safety_level=safety_level,
    )

    result = await dispatch(
        # A web session runs a caution operation at once; a bare token call would wait for approval.
        operator=_make_operator().model_copy(update={"web_session": True}),
        connector_id=f"{impl_id}-9",
        op_id="GET:/version",
        target=_FakeTarget(name="vrli-lab", host="vrli.lab.internal"),
        params={},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "connector_timeout"
    if uncertain:
        assert result.extras["execution_outcome"] == "uncertain"
        assert result.extras["retry"] is False
        assert "Do not run it again" in (result.error or "")
    else:
        assert "execution_outcome" not in result.extras
        assert "retry" not in result.extras


# ---------------------------------------------------------------------------
# Target with a tls_ca_pin: the pin is stale (#3867)
# ---------------------------------------------------------------------------

_PRESENTED: dict[str, str] = {
    "issuer": "CN=Example VMCA Root,O=Example",
    "subject": "CN=esx01.example.test",
    "sha256": "AA:BB:CC",
}


class _PinnedTarget(_FakeTarget):
    tls_ca_pin = "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----\n"
    tls_server_name = None


def test_pinned_target_says_the_pin_is_stale_and_shows_the_presented_certificate() -> None:
    out = result_connector_tls_verify_failed(
        "GET:/version",
        _make_tls_verify_connect_error(),
        _PinnedTarget(host="esx01.example.test"),
        duration_ms=1.0,
        presented=_PRESENTED,
    )

    assert out.error is not None
    assert "pin is stale" in out.error
    assert "VMCA root" in out.error
    assert "CN=Example VMCA Root,O=Example" in out.error
    # The unpinned advice ("set tls_ca_pin", last resort) is not repeated.
    assert "SSL_CERT_FILE" not in out.error
    assert "verify_tls=false" not in out.error
    extras = out.extras
    assert extras["error_code"] == "connector_tls_verify_failed"
    assert extras["pin_stale"] is True
    assert extras["presented_certificate"] == _PRESENTED
    assert "remediation_secure" not in extras


def test_pinned_target_without_a_readable_certificate_says_so() -> None:
    out = result_connector_tls_verify_failed(
        "GET:/version",
        _make_tls_verify_connect_error(),
        _PinnedTarget(),
        duration_ms=1.0,
        presented=None,
    )

    assert out.error is not None
    assert "pin is stale" in out.error
    assert "could not read the certificate" in out.error
    assert out.extras["presented_certificate"] is None
    assert out.extras["error_code"] == "connector_tls_verify_failed"


def test_unpinned_target_keeps_the_original_advice() -> None:
    out = result_connector_tls_verify_failed(
        "GET:/version",
        _make_tls_verify_connect_error(),
        _FakeTarget(),
        duration_ms=1.0,
        presented=_PRESENTED,
    )

    assert out.error is not None
    assert "pin is stale" not in out.error
    assert "pin_stale" not in out.extras
    assert "presented_certificate" not in out.extras


def test_presented_certificate_text_is_sanitized() -> None:
    out = result_connector_tls_verify_failed(
        "GET:/version",
        _make_tls_verify_connect_error(),
        _PinnedTarget(),
        duration_ms=1.0,
        presented={"issuer": "CN=x\n" + "y" * 600, "subject": "CN=s", "sha256": "AA"},
    )

    issuer = out.extras["presented_certificate"]["issuer"]
    assert len(issuer) <= 256 + len("...<truncated>")


@pytest.mark.asyncio
async def test_dispatch_pinned_target_reads_the_presented_certificate(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, int | None, str | None]] = []

    async def _fake_probe(host: str, port: int | None, server_name: str | None) -> dict[str, str]:
        seen.append((host, port, server_name))
        return _PRESENTED

    monkeypatch.setattr("meho_backplane.operations.dispatcher.probe_presented_leaf", _fake_probe)
    register_connector_v2(
        product="vcfops", version="9", impl_id="vcfops-rest", cls=_TlsVerifyFailConnector
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest",
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-9",
        op_id="GET:/version",
        target=_PinnedTarget(host="esx01.example.test"),
        params={},
    )

    assert seen == [("esx01.example.test", 443, None)]
    assert result.extras["pin_stale"] is True
    assert result.extras["presented_certificate"] == _PRESENTED


@pytest.mark.asyncio
async def test_dispatch_unpinned_target_does_not_probe(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("an unpinned target must not be probed")

    monkeypatch.setattr("meho_backplane.operations.dispatcher.probe_presented_leaf", _boom)
    register_connector_v2(
        product="vcfops", version="9", impl_id="vcfops-rest", cls=_TlsVerifyFailConnector
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest",
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-9",
        op_id="GET:/version",
        target=_FakeTarget(),
        params={},
    )

    assert "pin_stale" not in result.extras


def _other_host_text(
    reason: str,
    where: str = "login.example.test:443",
    which: str = "not the target's own host",
) -> str:
    return (
        f"connector_tls_verify_failed: the certificate of {where} did not pass "
        f"MEHO's check: {reason}. {where} is {which}, so the "
        "TLS settings of the target do not apply there; MEHO checks it with its own trust "
        f"store. Fix the certificate of {where}, or MEHO's trust store, so that "
        "the check passes. See docs/codebase/error-message-shape.md for the dispatch error "
        "convention."
    )


def _make_handshake_shaped_connect_error(
    verify_code: int, verify_message: str, url: str
) -> httpx.ConnectError:
    """Build the exception chain that a real failed TLS handshake gives.

    ``httpx.ConnectError`` has ``__cause__`` = ``httpcore.ConnectError``, and
    that one has no ``__cause__``: its ``ssl.SSLCertVerificationError`` is in
    ``__context__``. This is the chain of a real handshake against a server
    with a self-signed certificate (httpx 0.28, httpcore 1.0).
    """
    ssl_exc = ssl.SSLCertVerificationError(
        1, f"[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {verify_message}"
    )
    ssl_exc.verify_code = verify_code
    ssl_exc.verify_message = verify_message
    try:
        try:
            raise ssl_exc
        except ssl.SSLCertVerificationError as raised:
            raise httpcore.ConnectError(raised)  # noqa: B904 - the real chain has no cause here
    except httpcore.ConnectError as core_exc:
        exc = httpx.ConnectError(str(core_exc), request=httpx.Request("GET", url))
        exc.__cause__ = core_exc
    core = exc.__cause__
    assert isinstance(core, httpcore.ConnectError)
    assert core.__cause__ is None
    assert core.__context__ is ssl_exc
    return exc


class _FailsOnUrlConnector(_TlsVerifyFailConnector):
    """Raises a TLS-verify ``ConnectError`` for the request to :attr:`failing_url`."""

    impl_id = "vcfops-rest-url"
    failing_url = "https://login.example.test/token"
    verify_code = 20
    verify_message = "unable to get local issuer certificate"

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise _make_handshake_shaped_connect_error(
            self.verify_code, self.verify_message, self.failing_url
        )


class _UnverifiedTarget(_FakeTarget):
    verify_tls = False
    tls_ca_pin = None
    tls_server_name = None


@pytest.mark.asyncio
@pytest.mark.parametrize("target_class", [_UnverifiedTarget, _PinnedTarget])
@pytest.mark.parametrize(
    ("verify_code", "verify_message", "reason"),
    [
        (
            20,
            "unable to get local issuer certificate",
            "the certificate is not signed by an issuer that MEHO trusts",
        ),
        (
            62,
            "Hostname mismatch, certificate is not valid for 'login.example.test'.",
            "the certificate is not valid for this host name or address",
        ),
        (10, "certificate has expired", "the certificate has expired"),
    ],
)
async def test_dispatch_failure_on_another_host_names_that_host_and_its_one_remedy(
    target_class: type[_FakeTarget],
    verify_code: int,
    verify_message: str,
    reason: str,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probed: list[str] = []

    async def _fake_probe(host: str, port: int | None, server_name: str | None) -> dict[str, str]:
        probed.append(host)
        return _PRESENTED

    monkeypatch.setattr("meho_backplane.operations.dispatcher.probe_presented_leaf", _fake_probe)
    register_connector_v2(
        product="vcfops", version="9", impl_id="vcfops-rest-url", cls=_FailsOnUrlConnector
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest-url",
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    async def _call() -> Any:
        return await dispatch(
            operator=_make_operator(),
            connector_id="vcfops-rest-url-9",
            op_id="GET:/version",
            target=target_class(host="esx01.example.test"),
            params={},
        )

    monkeypatch.setattr(_FailsOnUrlConnector, "verify_code", verify_code)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_message", verify_message)
    monkeypatch.setattr(_FailsOnUrlConnector, "failing_url", "https://login.example.test/token")
    other = await _call()

    assert other.error == _other_host_text(reason)
    assert "Add the CA" not in other.error
    assert other.extras["remediation_secure"] == (
        "Fix the certificate of login.example.test:443, or MEHO's trust store, so that the "
        "check passes."
    )
    for word in ("tls_ca_pin", "verify_tls", "stale"):
        assert word not in other.error
    assert set(other.extras) == {
        "error_code",
        "host",
        "port",
        "exception_class",
        "exception_message",
        "remediation_secure",
        "verify_code",
    }
    assert other.extras["error_code"] == "connector_tls_verify_failed"
    assert other.extras["host"] == "login.example.test"
    assert other.extras["port"] == 443
    assert other.extras["verify_code"] == verify_code
    assert other.extras["exception_message"] == (
        f"certificate check failed on login.example.test:443: {reason}"
    )
    assert probed == []

    monkeypatch.setattr(_FailsOnUrlConnector, "failing_url", "https://esx01.example.test/version")
    own = await _call()

    assert own.extras["host"] == "esx01.example.test"
    assert own.error is not None
    if target_class is _PinnedTarget:
        assert own.extras["pin_stale"] is True
        assert probed == ["esx01.example.test"]
    else:
        assert "verify_tls=false" in own.error
        assert "tls_ca_pin" in own.error
        assert probed == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("verify_code", "verify_message", "reason"),
    [
        (
            20,
            "unable to get local issuer certificate",
            "the certificate is not signed by an issuer that MEHO trusts",
        ),
        (10, "certificate has expired", "the certificate has expired"),
    ],
)
async def test_dispatch_failure_on_another_port_of_the_target_host_names_that_port(
    verify_code: int,
    verify_message: str,
    reason: str,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The target is on port 443; the failed request goes to port 8443 of the same host."""
    probed: list[str] = []

    async def _fake_probe(host: str, port: int | None, server_name: str | None) -> dict[str, str]:
        probed.append(host)
        return _PRESENTED

    monkeypatch.setattr("meho_backplane.operations.dispatcher.probe_presented_leaf", _fake_probe)
    register_connector_v2(
        product="vcfops", version="9", impl_id="vcfops-rest-url", cls=_FailsOnUrlConnector
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest-url",
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_code", verify_code)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_message", verify_message)
    monkeypatch.setattr(
        _FailsOnUrlConnector, "failing_url", "https://esx01.example.test:8443/token"
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-url-9",
        op_id="GET:/version",
        target=_PinnedTarget(host="esx01.example.test"),
        params={},
    )

    assert result.error == _other_host_text(
        reason,
        where="esx01.example.test:8443",
        which="another port of the target's host",
    )
    assert "not the target's own host" not in result.error
    assert result.extras["host"] == "esx01.example.test"
    assert result.extras["port"] == 8443
    assert "pin_stale" not in result.extras
    assert probed == []


async def _register_url_connector(session: AsyncSession, embedding: Any) -> None:
    register_connector_v2(
        product="vcfops", version="9", impl_id="vcfops-rest-url", cls=_FailsOnUrlConnector
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest-url",
        op_id="GET:/version",
        embedding=embedding,
    )


#: An IPv4 address and the same address as an IPv4-mapped IPv6 address.
_MAPPED = "::ffff:a00:7"
_MAPPED_V4 = str(ipaddress.IPv6Address(_MAPPED).ipv4_mapped)
_V6_FORMS = ("fd00::5", "fd00:0:0:0:0:0:0:5", "fd00:0000::0005")
_MAPPED_FORMS = (_MAPPED_V4, _MAPPED, f"::ffff:{_MAPPED_V4}")
#: The same IPv4 address as an IPv4-compatible IPv6 address (96 zero bits first).
_COMPAT = "::a00:7"
_COMPAT_FORMS = (_MAPPED_V4, _COMPAT, f"::{_MAPPED_V4}")
_EXPIRED_MESSAGE = "certificate has expired (zqxlibraryword)"

#: (store URL, failing URL, every spelling of the store host): the same host.
_STORE_HOST_SPELLINGS: list[tuple[str, str, tuple[str, ...]]] = [
    ("https://[fd00::5]:8200", "https://[fd00:0:0:0:0:0:0:5]:8200/token", _V6_FORMS),
    ("https://[fd00:0:0:0:0:0:0:5]:8200", "https://[fd00::5]:8200/token", _V6_FORMS),
    ("https://[fd00::5]:8200", "https://[FD00:0000::0005]:8200/token", _V6_FORMS),
    (f"https://{_MAPPED_V4}:8200", f"https://[{_MAPPED}]:8200/token", _MAPPED_FORMS),
    (f"https://[{_MAPPED}]:8200", f"https://{_MAPPED_V4}:8200/token", _MAPPED_FORMS),
    ("https://[fe80::1]:8200", "https://[fe80::1%25en0]:8200/token", ("fe80::1", "en0")),
    ("https://keeper.example.:8200", "https://keeper.example:8200/token", ("keeper.example",)),
    ("https://keeper.example:8200", "https://keeper.example.:8200/token", ("keeper.example",)),
    ("https://[fd00::5]:8200", "https://[fd00::5]:9443/token", _V6_FORMS),
    (f"https://{_MAPPED_V4}:8200", f"https://[{_COMPAT}]:8200/token", _COMPAT_FORMS),
    (f"https://[{_COMPAT}]:8200", f"https://{_MAPPED_V4}:8200/token", _COMPAT_FORMS),
    (f"https://{_MAPPED_V4}:8200", f"https://{_MAPPED_V4}.:8200/token", _MAPPED_FORMS),
    (f"https://{_MAPPED_V4}.:8200", f"https://{_MAPPED_V4}.:8200/token", _MAPPED_FORMS),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("store_addr", "failing_url", "store_hosts", "verify_code", "verify_message", "library_word"),
    [
        (
            "https://login.example.test",
            "https://login.example.test/token",
            ("login.example.test",),
            62,
            "Hostname mismatch, certificate is not valid for 'login.example.test'.",
            "Hostname mismatch",
        ),
        (
            "https://login.example.test:8200",
            "https://login.example.test:8200/token",
            ("login.example.test",),
            10,
            "certificate has expired (zqxlibraryword)",
            "zqxlibraryword",
        ),
        (
            "https://keeper:8200",
            "https://keeper:8200/v1/token",
            ("keeper",),
            62,
            "Hostname mismatch, certificate is not valid for 'keeper'.",
            "Hostname mismatch",
        ),
        (
            "https://192.0.2.7:8200",
            "https://192.0.2.7:8200/token",
            ("192.0.2.7",),
            64,
            "IP address mismatch, certificate is not valid for '192.0.2.7'.",
            "IP address mismatch",
        ),
        (
            "https://[fd00::5]:8200",
            "https://[fd00::5]:8200/token",
            ("[fd00::5]", "fd00::5"),
            64,
            "IP address mismatch, certificate is not valid for 'fd00::5'.",
            "IP address mismatch",
        ),
        (
            "https://[fd00::5]:8200",
            "https://[fd00::5]:8200/token",
            ("[fd00::5]", "fd00::5"),
            20,
            "unable to get local issuer certificate",
            "local issuer",
        ),
        *[
            (store, failing, forms, 10, _EXPIRED_MESSAGE, "zqxlibraryword")
            for store, failing, forms in _STORE_HOST_SPELLINGS
        ],
    ],
)
async def test_answer_for_another_host_hides_the_secret_store_address(
    store_addr: str,
    failing_url: str,
    store_hosts: tuple[str, ...],
    verify_code: int,
    verify_message: str,
    library_word: str,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The sign-in host is the host of the secret store: the answer shows the store mark.

    No text of the TLS library is in the answer or in the audit row.
    """
    monkeypatch.setenv("VAULT_ADDR", store_addr)
    get_settings.cache_clear()
    await _register_url_connector(session, stub_embedding_service.encode_one.return_value)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_code", verify_code)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_message", verify_message)
    monkeypatch.setattr(_FailsOnUrlConnector, "failing_url", failing_url)

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-url-9",
        op_id="GET:/version",
        target=_UnverifiedTarget(host="esx01.example.test"),
        params={},
    )

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "GET:/version")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    stored = json.dumps(rows[0].payload["error"])

    assert result.error is not None
    assert result.error.startswith("connector_tls_verify_failed: the certificate of <secret store")
    texts = {"error": result.error, "audit": stored}
    texts.update({key: str(value) for key, value in result.extras.items()})
    for name, text in texts.items():
        for store_host in store_hosts:
            assert store_host.lower() not in text.lower(), name
        assert library_word not in text, name
        assert verify_message.rstrip(".") not in text, name
        assert ".<secret store>" not in text, name
        assert "<secret store>." not in text, name
    assert result.extras["host"] == "<secret store>"
    assert result.extras["verify_code"] == verify_code
    assert "<secret store>" in result.extras["remediation_secure"]
    assert result.extras["exception_message"].startswith(
        "certificate check failed on <secret store>"
    )


@pytest.mark.asyncio
async def test_answer_for_another_host_keeps_an_address_that_is_not_the_store_name(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A store set by name and a sign-in host set by address are different hosts."""
    monkeypatch.setenv("VAULT_ADDR", "https://keeper.example:8200")
    get_settings.cache_clear()
    await _register_url_connector(session, stub_embedding_service.encode_one.return_value)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_code", 10)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_message", _EXPIRED_MESSAGE)
    monkeypatch.setattr(_FailsOnUrlConnector, "failing_url", f"https://{_MAPPED_V4}:8200/token")

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-url-9",
        op_id="GET:/version",
        target=_UnverifiedTarget(host="esx01.example.test"),
        params={},
    )

    assert result.error is not None
    assert result.error.startswith(
        f"connector_tls_verify_failed: the certificate of {_MAPPED_V4}:8200 did not pass"
    )
    assert "<secret store>" not in result.error
    assert result.extras["host"] == _MAPPED_V4
    assert result.extras["port"] == 8200
    assert all("<secret store>" not in str(value) for value in result.extras.values())


@pytest.mark.parametrize(
    ("store_addr", "host", "expected"),
    [
        *[
            (store, httpx.URL(failing).raw_host.decode("ascii").lower(), True)
            for store, failing, _forms in _STORE_HOST_SPELLINGS
        ],
        ("https://keeper.example:8200", "KEEPER.example", True),
        ("https://keeper.example:8200", _MAPPED_V4, False),
        ("https://keeper.example:8200", "keeper.example.test", False),
        ("https://[fd00::5]:8200", "fd00::6", False),
        (None, "keeper.example", False),
    ],
)
def test_store_host_is_found_by_its_parsed_host(
    store_addr: str | None, host: str, expected: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    if store_addr is None:
        monkeypatch.delenv("VAULT_ADDR", raising=False)
    else:
        monkeypatch.setenv("VAULT_ADDR", store_addr)
    get_settings.cache_clear()

    assert _is_store_host(host) is expected


class _VerifiedTarget(_FakeTarget):
    verify_tls = True
    tls_ca_pin = None
    tls_server_name = None


@pytest.mark.asyncio
async def test_failure_on_the_target_own_host_keeps_its_answer_fields(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed check on the target's own host keeps the fields of its answer."""
    await _register_url_connector(session, stub_embedding_service.encode_one.return_value)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_code", 10)
    monkeypatch.setattr(_FailsOnUrlConnector, "verify_message", "certificate has expired")
    monkeypatch.setattr(_FailsOnUrlConnector, "failing_url", "https://esx01.example.test/version")

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-url-9",
        op_id="GET:/version",
        target=_VerifiedTarget(host="esx01.example.test"),
        params={},
    )

    assert result.extras["error_code"] == "connector_tls_verify_failed"
    assert result.extras["host"] == "esx01.example.test"
    assert set(result.extras) == {
        "error_code",
        "exception_class",
        "exception_message",
        "host",
        "remediation_ca_pin",
        "remediation_last_resort",
        "remediation_secure",
    }


class _SignInFailsAfterSessionEndConnector(_TlsVerifyFailConnector):
    """The first call ends with :attr:`ended_status`; the new sign-in fails its TLS check.

    The certificate failure is on the sign-in host, not on the target's own host.
    """

    impl_id = "vcfops-rest-relogin"
    ended_status = 401

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self.calls = getattr(self, "calls", 0) + 1
        if self.calls == 1:
            request = httpx.Request(method, f"https://{target.host}{path}")
            response = httpx.Response(self.ended_status, request=request)
            raise httpx.HTTPStatusError("session ended", request=request, response=response)
        exc = _make_tls_verify_connect_error()
        exc.request = httpx.Request("POST", "https://login.example.test/token")
        raise exc

    async def invalidate_session(self, target: Any, *, rejected: Any = None) -> None:
        return None

    def is_session_expired(self, response: httpx.Response) -> bool:
        return response.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("ended_status", [401, 403])
async def test_new_sign_in_after_session_end_keeps_the_certificate_answer(
    ended_status: int,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """401 runs the re-login path; 403 runs the "session ended" hook path."""
    monkeypatch.setattr(_SignInFailsAfterSessionEndConnector, "ended_status", ended_status)
    register_connector_v2(
        product="vcfops",
        version="9",
        impl_id="vcfops-rest-relogin",
        cls=_SignInFailsAfterSessionEndConnector,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vcfops",
        version="9",
        impl_id="vcfops-rest-relogin",
        op_id="GET:/version",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vcfops-rest-relogin-9",
        op_id="GET:/version",
        target=_UnverifiedTarget(host="esx01.example.test"),
        params={},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "connector_tls_verify_failed"
    assert result.extras["host"] == "login.example.test"
    assert result.error is not None
    assert result.error.startswith("connector_tls_verify_failed:")

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "GET:/version")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "error"


def test_reason_finder_stops_on_a_loop_in_the_exception_chain() -> None:
    first = httpx.ConnectError("first")
    second = httpcore.ConnectError("second")
    first.__cause__ = second
    second.__context__ = first

    assert _verify_code(first) is None
    assert _verify_reason(None) == "the certificate check failed"


_NOT_TRUSTED = "the certificate is not signed by an issuer that MEHO trusts"
_SELF_SIGNED = "the certificate is self-signed and MEHO does not trust it"
_UNTRUSTED_ROOT = (
    "the certificate chain ends in a self-signed root certificate that MEHO does not trust"
)
_WRONG_NAME = "the certificate is not valid for this host name or address"


@pytest.mark.parametrize(
    ("verify_code", "reason"),
    [
        (2, _NOT_TRUSTED),
        (9, "the certificate is not valid yet"),
        (10, "the certificate has expired"),
        (18, _SELF_SIGNED),
        (19, _UNTRUSTED_ROOT),
        (20, _NOT_TRUSTED),
        (21, _NOT_TRUSTED),
        (23, "the certificate is revoked"),
        (62, _WRONG_NAME),
        (64, _WRONG_NAME),
        (85, "the certificate check failed (OpenSSL verify code 85)"),
    ],
)
def test_each_verify_code_gets_its_own_sentence(verify_code: int, reason: str) -> None:
    exc = _make_handshake_shaped_connect_error(
        verify_code, "zqxlibraryword", "https://login.example.test/token"
    )

    assert _verify_code(exc) == verify_code
    assert _verify_reason(verify_code) == reason
    assert "zqxlibraryword" not in _verify_reason(verify_code)


_LOGIN_HOST = "login.example.test"


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _make_test_ca(name: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = _key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_leaf(
    issuer: tuple[ec.EllipticCurvePrivateKey, x509.Certificate] | None,
    *,
    names: list[x509.GeneralName],
    starts: timedelta = timedelta(minutes=-1),
    ends: timedelta = timedelta(days=1),
    key_ids: bool = True,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """A server certificate; *issuer* ``None`` makes it self-signed."""
    key = _key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _LOGIN_HOST)])
    signer_key, issuer_name = (key, subject) if issuer is None else (issuer[0], issuer[1].subject)
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + starts)
        .not_valid_after(now + ends)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    )
    if key_ids:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()),
            critical=False,
        ).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    return key, builder.sign(signer_key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


async def _real_handshake_error(
    leaf: tuple[ec.EllipticCurvePrivateKey, x509.Certificate],
    trusted: x509.Certificate,
    tmp_path: Path,
    *,
    sni_hostname: str | None,
    chain_certs: tuple[x509.Certificate, ...] = (),
) -> httpx.ConnectError:
    """The error of a real TLS handshake of httpx against a local server with *leaf*.

    The server sends *chain_certs* after *leaf*.
    """
    chain = tmp_path / "server.pem"
    chain.write_bytes(
        _pem(leaf[1])
        + b"".join(_pem(cert) for cert in chain_certs)
        + leaf[0].private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(chain)
    client_ctx = ssl.create_default_context(cadata=_pem(trusted).decode("ascii"))

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0, ssl=server_ctx)
    port = server.sockets[0].getsockname()[1]
    extensions = {} if sni_hostname is None else {"sni_hostname": sni_hostname}
    try:
        async with httpx.AsyncClient(verify=client_ctx) as client:
            with pytest.raises(httpx.ConnectError) as caught:
                await client.get(f"https://127.0.0.1:{port}/token", extensions=extensions)
    finally:
        server.close()
        await server.wait_closed()
    return caught.value


_LOGIN_NAMES: list[x509.GeneralName] = [x509.DNSName(_LOGIN_HOST)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "verify_code", "reason"),
    [
        ("expired", 10, "the certificate has expired"),
        ("not-yet-valid", 9, "the certificate is not valid yet"),
        ("wrong-name", 62, _WRONG_NAME),
        ("wrong-ip", 64, _WRONG_NAME),
        ("unknown-issuer", 20, _NOT_TRUSTED),
        ("self-signed", 18, _SELF_SIGNED),
        ("untrusted-root", 19, _UNTRUSTED_ROOT),
        ("no-key-ids", 85, "the certificate check failed (OpenSSL verify code 85)"),
    ],
)
async def test_reason_finder_reads_the_reason_of_a_real_handshake_chain(
    case: str, verify_code: int, reason: str, tmp_path: Path
) -> None:
    ca = _make_test_ca("meho-test-trusted-ca")
    sni: str | None = _LOGIN_HOST
    chain_certs: tuple[x509.Certificate, ...] = ()
    if case == "expired":
        leaf = _make_leaf(
            ca, names=_LOGIN_NAMES, starts=-timedelta(days=2), ends=-timedelta(days=1)
        )
    elif case == "not-yet-valid":
        leaf = _make_leaf(ca, names=_LOGIN_NAMES, starts=timedelta(days=1), ends=timedelta(days=2))
    elif case == "wrong-name":
        leaf = _make_leaf(ca, names=[x509.DNSName("other.example.test")])
    elif case == "wrong-ip":
        leaf = _make_leaf(ca, names=[x509.IPAddress(ipaddress.ip_address("127.0.0.2"))])
        sni = None
    elif case == "unknown-issuer":
        leaf = _make_leaf(_make_test_ca("meho-test-unknown-ca"), names=_LOGIN_NAMES)
    elif case == "self-signed":
        leaf = _make_leaf(None, names=_LOGIN_NAMES)
    elif case == "untrusted-root":
        root = _make_test_ca("meho-test-untrusted-root")
        leaf = _make_leaf(root, names=_LOGIN_NAMES)
        chain_certs = (root[1],)
    else:
        leaf = _make_leaf(ca, names=_LOGIN_NAMES, key_ids=False)

    exc = await _real_handshake_error(
        leaf, ca[1], tmp_path, sni_hostname=sni, chain_certs=chain_certs
    )

    assert _verify_code(exc) == verify_code
    assert _verify_reason(_verify_code(exc)) == reason
