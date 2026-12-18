# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for HttpConnector adapter (G0.2-T3).

Coverage matrix (per Task #242 acceptance criteria):

* ``HttpConnector`` class exists and is importable from the adapters package.
* Instantiating a subclass that omits the ABC methods raises :exc:`TypeError`;
  a direct ``HttpConnector()`` call also raises because the ABC methods are
  abstract.
* A subclass that overrides ``auth_headers`` + all three ABC methods can be
  instantiated and run an end-to-end request against a respx-mocked endpoint.
* 5xx response on GET retries exactly 3 times (4 total calls) then re-raises
  :exc:`httpx.HTTPStatusError`.
* 4xx response (e.g. 404) does NOT retry — exactly 1 call, then re-raise.
* :exc:`httpx.ConnectError` retries exactly 3 times (4 total calls).
* Per-target client pool: the same target reuses the same
  :class:`httpx.AsyncClient`; distinct targets get distinct clients.
* Cross-tenant isolation (evoila/meho#1682): two same-named targets in
  different tenants with different hosts get distinct host-bound clients,
  and a dispatch for one tenant never reaches the other tenant's host.
* ``aclose()`` closes all pooled clients and empties the pool dict.

Per-target TLS trust (evoila/meho#1774, #1781):

* ``verify_tls=True`` (the default) builds the client with **no**
  ``verify=`` argument, so httpx keeps verification on against the global
  ``SSL_CERT_FILE`` / chart trust-bundle path — byte-identical to a target
  with no TLS opt-out at all (asserted via construction-kwarg inspection
  and the live transport ``SSLContext``).
* ``verify_tls=False`` builds the client with the module-cached insecure
  ``SSLContext`` (``check_hostname is False`` **and** ``verify_mode ==
  ssl.CERT_NONE``, set in that field order).
* Flipping ``verify_tls`` yields a different pool key and a freshly built
  client — the stale client is never reused.
* The ``(tenant_id, id)`` prefix is intact after the append, so same-named
  targets in different tenants still get distinct clients.

Per-target base URL (evoila/meho#2873):

* The resolved ``_base_url`` is a third ``extra_cache_dimensions`` slot, so a
  PATCH changing ``extras.scheme`` — or ``host`` / ``port`` — rotates the
  pool entry the same way a TLS-trust change does (``base_url`` is fixed at
  client construction).
* The lookup is polymorphic through the subclass ``_base_url`` seam: the
  Prometheus and Loki plain-HTTP overrides rotate the key on a scheme change
  that keying on the base ``_effective_scheme`` alone would miss.
* An invalid ``extras.scheme`` fails loud at key derivation (``ValueError``)
  rather than serving the stale client.
"""

from __future__ import annotations

import datetime as _dt
import gzip
import json
import socket as _socket
import ssl
import tempfile as _tempfile
import threading as _threading
import types
import zlib
from collections.abc import AsyncIterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch
from uuid import UUID

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.call_headers import CallHeaders
from meho_backplane.connectors._shared.pinned_transport import _PinnedAsyncBackend
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.adapters import http as http_adapter
from meho_backplane.connectors.adapters.http import HttpConnector as _HttpConnectorDirect
from meho_backplane.connectors.adapters.http import (
    ResponseTooLargeError,
    SsrfBlockedError,
    _build_ca_pinned_ssl_context,
    _ca_pin_digest,
    _effective_scheme,
    _resolve_max_response_bytes,
    _retryable,
    _same_origin,
    _SameOriginRedirectClient,
)
from meho_backplane.connectors.loki import LokiConnector
from meho_backplane.connectors.prometheus import PrometheusConnector
from meho_backplane.connectors.schemas import (
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.targets.ssrf_guard import TARGET_SSRF_ALLOWLIST_ENV

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_operator(raw_jwt: str = "") -> Operator:
    """Return a minimal :class:`Operator` carrying *raw_jwt* for the auth surface."""
    return Operator(
        sub="test-operator",
        name=None,
        email=None,
        raw_jwt=raw_jwt,
        tenant_id=UUID(int=0),
        tenant_role=TenantRole.OPERATOR,
    )


def _make_target(
    name: str = "test-target",
    host: str = "vcenter.example.com",
    port: int = 443,
    *,
    target_id: str = "11111111-1111-1111-1111-111111111111",
    tenant_id: str = "00000000-0000-0000-0000-000000000000",
    verify_tls: bool = True,
    tls_ca_pin: str | None = None,
    tls_server_name: str | None = None,
    extras: dict[str, Any] | None = None,
) -> Any:
    """Return a minimal duck-typed Target stub.

    Carries ``id`` and ``tenant_id`` because the pooled-client cache is
    keyed on ``target_cache_key`` (``(tenant_id, id)``); a double missing
    either field raises ``AttributeError`` the moment it reaches the pool
    (evoila/meho#1682). ``verify_tls`` defaults to ``True`` — the
    default-secure model value (T1 #1780) — and ``tls_ca_pin`` to ``None``
    (no pin, T5 #1784), so the pool-key suffix and the no-``verify=``
    construction path match a verifying, unpinned target.
    ``tls_server_name`` defaults to ``None`` (#2002) — no SNI / cert-verify
    override, so the dispatch derives the verification name from ``host``.
    ``extras`` mirrors the model's NOT NULL ``{}`` default (#2587) — no
    ``scheme`` key, so ``_base_url`` builds an ``https`` URL as before.
    """
    return types.SimpleNamespace(
        name=name,
        host=host,
        port=port,
        id=target_id,
        tenant_id=tenant_id,
        auth_model="impersonation",
        verify_tls=verify_tls,
        tls_ca_pin=tls_ca_pin,
        tls_server_name=tls_server_name,
        extras=extras if extras is not None else {},
    )


def _client_ssl_context(client: httpx.AsyncClient) -> ssl.SSLContext:
    """Return the live :class:`ssl.SSLContext` httpx built for *client*.

    httpx consumes ``verify`` at construction into the transport's
    ``httpcore`` connection pool; the resolved context is reachable at
    ``client._transport._pool._ssl_context``. Reaching into the private
    attribute is intentional — it is the only way to assert what the
    transport will actually present on the wire (verification on vs off)
    rather than what kwarg was passed in.
    """
    return client._transport._pool._ssl_context  # type: ignore[attr-defined,no-any-return]


class _ConcreteHttpConnector(HttpConnector):
    """Minimal concrete subclass — overrides auth_headers + all ABC methods."""

    product = "test-http"

    async def auth_headers(self, target: Any, operator: Operator) -> dict[str, str]:
        return {"Authorization": f"Bearer {operator.raw_jwt}"}

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Import / instantiation
# ---------------------------------------------------------------------------


def test_http_connector_importable_from_adapters_package() -> None:
    assert HttpConnector is _HttpConnectorDirect


def test_http_connector_abstract_cannot_be_instantiated_directly() -> None:
    with pytest.raises(TypeError):
        HttpConnector()  # type: ignore[abstract]


def test_http_connector_subclass_missing_auth_headers_works() -> None:
    """HttpConnector's own methods are NOT abstract — subclass with only ABC
    methods can be instantiated; calling auth_headers raises NotImplementedError."""

    class _MissingAuth(HttpConnector):
        product = "test"

        async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
            raise NotImplementedError

        async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
            raise NotImplementedError

        async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
            raise NotImplementedError

    conn = _MissingAuth()
    assert conn is not None


def test_concrete_subclass_instantiates() -> None:
    conn = _ConcreteHttpConnector()
    assert conn.product == "test-http"
    assert conn._clients == {}


# ---------------------------------------------------------------------------
# End-to-end with respx mock
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_json_success() -> None:
    """Subclass end-to-end: GET /api/items returns mocked JSON via respx."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(200, json={"items": [1, 2, 3]})
        result = await conn._get_json(target, "/api/items", operator=_make_operator("tok-abc"))

    assert result == {"items": [1, 2, 3]}
    await conn.aclose()


@pytest.mark.asyncio
async def test_auth_headers_forwarded() -> None:
    """auth_headers() result is sent as request headers."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/me").respond(200, json={"sub": "u1"})
        await conn._get_json(target, "/api/me", operator=_make_operator("my-jwt"))

    assert route.called
    sent_headers = route.calls[0].request.headers
    assert sent_headers["authorization"] == "Bearer my-jwt"
    await conn.aclose()


# ---------------------------------------------------------------------------
# tls_server_name — SNI / cert-verify host decoupled from Host (#2002)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tls_server_name_threads_sni_extension_on_get() -> None:
    """A target with ``tls_server_name`` set dispatches the SNI override.

    Acceptance criterion (#2002): the dispatched request carries
    ``extensions["sni_hostname"] == tls_server_name`` (the TLS SNI +
    cert-CN/SAN verification name) while ``url.host`` — and therefore the
    connect address and the wire ``Host:`` header — stays the routed
    ``host`` (the IP a cert-CN-pinning appliance accepts). This is the
    decoupling that lets ``verify_tls=true`` survive a deliberate
    ``Host``≠cert-CN mismatch (``httpcore`` resolves
    ``server_hostname = request.extensions["sni_hostname"]``).
    """
    conn = _ConcreteHttpConnector()
    target = _make_target(host="10.0.0.5", tls_server_name="vrli.corp.example")

    async with respx.mock(base_url="https://10.0.0.5") as mock:
        route = mock.get("/api/v2/version").respond(200, json={"version": "9.0"})
        await conn._get_json(target, "/api/v2/version", operator=_make_operator("t"))

    assert route.called
    req = route.calls[0].request
    # SNI / cert-verify name = the override.
    assert req.extensions["sni_hostname"] == "vrli.corp.example"
    # Connect address + Host header = the routed IP, NOT the SNI name.
    assert req.url.host == "10.0.0.5"
    assert req.headers["host"] == "10.0.0.5"
    await conn.aclose()


@pytest.mark.asyncio
async def test_tls_server_name_threads_sni_extension_on_post() -> None:
    """``_post_json`` threads the SNI override on non-idempotent verbs too."""
    conn = _ConcreteHttpConnector()
    target = _make_target(host="10.0.0.5", tls_server_name="vrli.corp.example")

    async with respx.mock(base_url="https://10.0.0.5") as mock:
        route = mock.post("/api/v2/sessions").respond(200, json={"ok": True})
        await conn._post_json(
            target,
            "/api/v2/sessions",
            operator=_make_operator("t"),
            json={"provider": "Local"},
        )

    assert route.called
    req = route.calls[0].request
    assert req.extensions["sni_hostname"] == "vrli.corp.example"
    assert req.url.host == "10.0.0.5"
    assert req.headers["host"] == "10.0.0.5"
    await conn.aclose()


@pytest.mark.asyncio
async def test_no_tls_server_name_omits_sni_extension() -> None:
    """Default ``tls_server_name=None`` dispatches byte-identically to today.

    No ``sni_hostname`` extension is set, so ``httpcore`` derives the SNI /
    verification name from ``base_url`` (``url.host``) exactly as before
    the override existed — the additive-default-secure contract.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target(host="vcenter.example.com")  # tls_server_name=None

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/items").respond(200, json={"items": []})
        await conn._get_json(target, "/api/items", operator=_make_operator("t"))

    assert route.called
    req = route.calls[0].request
    assert "sni_hostname" not in req.extensions
    assert req.url.host == "vcenter.example.com"
    await conn.aclose()


def test_request_extensions_helper_maps_override_and_default() -> None:
    """``_request_extensions`` returns the SNI dict when set, ``{}`` otherwise."""
    conn = _ConcreteHttpConnector()
    assert conn._request_extensions(_make_target(tls_server_name="cn.example")) == {
        "sni_hostname": "cn.example"
    }
    assert conn._request_extensions(_make_target()) == {}
    # Empty string is treated as "no override" (falsy), like the API
    # boundary's nullable-string clear semantics.
    assert conn._request_extensions(_make_target(tls_server_name="")) == {}


# ---------------------------------------------------------------------------
# _post_json — verb honoring, form-encoded body, header merge (#1968)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("verb", ["POST", "PUT", "PATCH", "DELETE"])
async def test_post_json_honors_actual_verb(verb: str) -> None:
    """_post_json sends the request with the *actual* non-idempotent verb.

    Regression for #1968: the seam previously hardcoded ``POST``, so an
    ingested ``PUT``/``PATCH``/``DELETE`` was silently downgraded.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.request(verb, "/api/widget/1").respond(200, json={"ok": True})
        result = await conn._post_json(
            target,
            "/api/widget/1",
            operator=_make_operator("tok"),
            verb=verb,
            json={"field": "v"},
        )

    assert result == {"ok": True}
    assert route.called
    assert route.calls[0].request.method == verb
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_form_encoded_body() -> None:
    """_post_json with data= sends an application/x-www-form-urlencoded body.

    Covers the OAuth2 token-grant + vRLI/nsx session-login shapes (#1968).
    """
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.post("/oauth/token").respond(200, json={"access_token": "t"})
        result = await conn._post_json(
            target,
            "/oauth/token",
            operator=_make_operator("tok"),
            data={"grant_type": "client_credentials", "scope": "read"},
        )

    assert result == {"access_token": "t"}
    sent = route.calls[0].request
    assert sent.headers["content-type"] == "application/x-www-form-urlencoded"
    assert sent.content == b"grant_type=client_credentials&scope=read"
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_extra_headers_merged() -> None:
    """_post_json adds extra_headers to auth_headers; the sign-in header stays.

    A call header that clashes with a sign-in header is refused (see
    ``test_call_header_with_a_reserved_name_is_refused_before_any_request``).
    """
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.post("/api/widget").respond(201, json={"id": 1})
        await conn._post_json(
            target,
            "/api/widget",
            operator=_make_operator("my-jwt"),
            json={"name": "w"},
            extra_headers={"X-Idempotency-Key": "abc"},
        )

    sent = route.calls[0].request.headers
    assert sent["x-idempotency-key"] == "abc"
    assert sent["authorization"] == "Bearer my-jwt"
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_default_timeout_is_client_default() -> None:
    """Omitting ``timeout`` keeps the pooled client's 30s default on the wire.

    ``httpx.build_request`` folds ``USE_CLIENT_DEFAULT`` to the client's own
    ``Timeout`` into ``request.extensions['timeout']``, so a caller that does
    not pass ``timeout`` dispatches byte-identically to before the override
    existed — the ``connect=5 / read=30 / write=30 / pool=5`` client default.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.post("/api/widget").respond(201, json={"id": 1})
        await conn._post_json(target, "/api/widget", operator=_make_operator("t"), json={"n": 1})

    req = route.calls[0].request
    assert req.extensions["timeout"] == {"connect": 5.0, "read": 30.0, "write": 30.0, "pool": 5.0}
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_timeout_override_reaches_wire_request() -> None:
    """An explicit ``timeout`` overrides the client default for that one request.

    Guards the #3076 seam: the synchronous library-item deploys pass a
    generous read/write ceiling so a multi-GB appliance copy is not cut off
    at the 30s client-default read timeout. The override rides
    ``request.extensions['timeout']``; connect/pool stay fast so a dead
    target still fails fast.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target()
    override = httpx.Timeout(connect=5.0, read=1800.0, write=1800.0, pool=5.0)

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.post("/api/widget").respond(201, json={"id": 1})
        await conn._post_json(
            target,
            "/api/widget",
            operator=_make_operator("t"),
            json={"n": 1},
            timeout=override,
        )

    req = route.calls[0].request
    assert req.extensions["timeout"] == {
        "connect": 5.0,
        "read": 1800.0,
        "write": 1800.0,
        "pool": 5.0,
    }
    await conn.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("verb", ["GET", "HEAD", "OPTIONS", "get"])
async def test_post_json_rejects_idempotent_verb(verb: str) -> None:
    """_post_json refuses idempotent verbs — they belong on the retried path."""
    conn = _ConcreteHttpConnector()
    target = _make_target()
    with pytest.raises(ValueError, match="non-idempotent"):
        await conn._post_json(target, "/api/x", operator=_make_operator("t"), verb=verb)
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_rejects_json_and_data_together() -> None:
    """_post_json refuses a json= and data= body in the same call."""
    conn = _ConcreteHttpConnector()
    target = _make_target()
    with pytest.raises(ValueError, match="not both"):
        await conn._post_json(
            target,
            "/api/x",
            operator=_make_operator("t"),
            json={"a": 1},
            data={"b": 2},
        )
    await conn.aclose()


@pytest.mark.asyncio
async def test_request_json_extra_headers_merged() -> None:
    """_request_json forwards extra_headers (header-located params on a GET)."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/items").respond(200, json={"items": []})
        await conn._request_json(
            target,
            "GET",
            "/api/items",
            operator=_make_operator("my-jwt"),
            extra_headers={"X-Tenant": "acme"},
        )

    sent = route.calls[0].request.headers
    assert sent["x-tenant"] == "acme"
    assert sent["authorization"] == "Bearer my-jwt"
    await conn.aclose()


# ---------------------------------------------------------------------------
# 204 / empty-body responses return {} instead of raising (#3082)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("verb", ["POST", "DELETE"])
async def test_post_json_204_no_content_returns_empty_payload(verb: str) -> None:
    """A 204-No-Content write ack returns ``{}`` — no JSONDecodeError.

    Regression for #3082: vCenter acknowledges
    ``POST /vcenter/vm/{vm}/power?action=<verb>`` (and
    ``DELETE /vcenter/vm/{vm}``) with 204 and no body; the unconditional
    ``resp.json()`` raised *after* the write took effect at the vendor,
    reporting a succeeded write as ``connector_error``.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.request(verb, "/api/vcenter/vm/vm-1/power").respond(204)
        result = await conn._post_json(
            target,
            "/api/vcenter/vm/vm-1/power",
            operator=_make_operator("tok"),
            verb=verb,
        )

    assert result == {}
    assert route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_200_empty_body_returns_empty_payload() -> None:
    """A 200 with a zero-byte body returns ``{}`` — same guard, different status (#3082)."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/widget").respond(200)
        result = await conn._post_json(
            target, "/api/widget", operator=_make_operator("tok"), json={"n": 1}
        )

    assert result == {}
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_200_with_json_body_unchanged_by_empty_guard() -> None:
    """A 200 with a JSON body parses exactly as before the #3082 guard."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/widget").respond(200, json={"value": "vm-42"})
        result = await conn._post_json(
            target, "/api/widget", operator=_make_operator("tok"), json={"n": 1}
        )

    assert result == {"value": "vm-42"}
    await conn.aclose()


@pytest.mark.asyncio
async def test_request_json_204_no_content_returns_empty_payload() -> None:
    """The retried idempotent path shares the empty-body guard (#3082 symmetry)."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/ack-only").respond(204)
        result = await conn._request_json(
            target, "GET", "/api/ack-only", operator=_make_operator("tok")
        )

    assert result == {}
    await conn.aclose()


# ---------------------------------------------------------------------------
# Response-body byte cap — reject oversize before buffer+parse
# ---------------------------------------------------------------------------


def test_resolve_max_response_bytes_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """The cap honours a positive env override and fails safe on garbage."""
    monkeypatch.setenv("MEHO_CONNECTOR_MAX_RESPONSE_BYTES", "4096")
    assert _resolve_max_response_bytes() == 4096

    # Non-integer and non-positive values fall back to the default, so a
    # typo never silently disables the guard.
    default = http_adapter._DEFAULT_MAX_RESPONSE_BYTES
    monkeypatch.setenv("MEHO_CONNECTOR_MAX_RESPONSE_BYTES", "not-a-number")
    assert _resolve_max_response_bytes() == default
    monkeypatch.setenv("MEHO_CONNECTOR_MAX_RESPONSE_BYTES", "0")
    assert _resolve_max_response_bytes() == default
    monkeypatch.delenv("MEHO_CONNECTOR_MAX_RESPONSE_BYTES", raising=False)
    assert _resolve_max_response_bytes() == default


def test_oversize_error_is_connector_error_shaped_and_not_retryable() -> None:
    """The cap error flattens to ``connector_error`` and is never retried.

    It is a plain :class:`Exception` — outside the ``httpx.ConnectError`` /
    ``httpx.HTTPStatusError`` families the dispatcher special-cases — so it
    falls through to the generic ``except Exception`` arm that builds the
    structured ``connector_error`` envelope. Being outside those families
    also keeps it out of :func:`_retryable`, so a deterministic over-cap
    verdict does not burn the idempotent-path tenacity budget.
    """
    err = ResponseTooLargeError("too big")
    assert not isinstance(err, (httpx.ConnectError, httpx.HTTPStatusError))
    assert _retryable(err) is False


@pytest.mark.asyncio
async def test_request_json_rejects_oversize_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A GET body over the cap is rejected before it is ever ``resp.json()``-parsed.

    The body is deliberately **invalid** JSON: if the transport buffered and
    parsed it (the pre-#297 behaviour), the call would surface a
    :exc:`json.JSONDecodeError`, not :exc:`ResponseTooLargeError`. Asserting
    the cap error is raised proves the body was refused before the parse.
    Here the over-cap size is declared via ``Content-Length``, so the
    fast-reject arm fires.
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    oversize_invalid_json = b"{ not valid json " + b"x" * 4096

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/inventory").respond(
            200,
            content=oversize_invalid_json,
            headers={"content-type": "application/json"},
        )
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await conn._request_json(
                target, "GET", "/api/inventory", operator=_make_operator("tok")
            )

    assert "cap" in str(exc_info.value)
    assert "Content-Length" in str(exc_info.value)
    assert route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_capped_read_skips_content_length_check_for_head(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A HEAD answer has no body: its ``Content-Length`` is the resource's size.

    A HEAD on a file larger than the cap must succeed, while a GET that
    declares the same length is still refused.
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    big = {"content-length": str(6 * 1024**3)}

    async with respx.mock(base_url="https://files.example.com") as mock:
        mock.head("/big.iso").respond(200, headers=big)
        mock.get("/big.iso").respond(200, headers=big)
        async with httpx.AsyncClient(base_url="https://files.example.com") as client:
            head = await http_adapter._read_capped_json_response(client, "HEAD", "/big.iso")
            with pytest.raises(ResponseTooLargeError):
                await http_adapter._read_capped_json_response(client, "GET", "/big.iso")

    assert head.status_code == 200
    assert head.headers["content-length"] == str(6 * 1024**3)


@pytest.mark.asyncio
async def test_request_json_rejects_oversize_response_without_content_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An oversize body with no ``Content-Length`` is caught by the streamed total.

    An absent (or understated) length header cannot smuggle an oversize body
    past the guard: the running byte total across ``aiter_raw`` chunks aborts
    once the cap is exceeded, before the whole body is buffered.
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    oversize = b'{"items": "' + b"y" * 4096 + b'"}'

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        # A ``ByteStream`` response has no ``Content-Length`` header, so the
        # fast-reject arm is skipped and the streaming running-total guard is
        # the one exercised here.
        mock.get("/api/events").respond(
            200,
            stream=httpx.ByteStream(oversize),
            headers={"content-type": "application/json"},
        )
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await conn._request_json(target, "GET", "/api/events", operator=_make_operator("tok"))

    assert "Content-Length" not in str(exc_info.value)
    assert "cap" in str(exc_info.value)
    await conn.aclose()


@pytest.mark.asyncio
async def test_oversize_response_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    """The idempotent path does not retry an over-cap rejection — exactly one call.

    The cap verdict is deterministic, so — like the 4xx and SSRF-block arms —
    it must not consume the tenacity retry budget (which would re-transfer the
    oversize body three more times).
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/inventory").respond(
            200,
            content=b"x" * 4096,
            headers={"content-type": "application/json"},
        )
        with pytest.raises(ResponseTooLargeError):
            await conn._request_json(
                target, "GET", "/api/inventory", operator=_make_operator("tok")
            )

    assert route.call_count == 1
    await conn.aclose()


@pytest.mark.asyncio
async def test_request_json_under_cap_returns_parsed_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An under-cap JSON response parses to its payload unchanged (regression guard)."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(200, json={"items": [1, 2, 3]})
        result = await conn._request_json(
            target, "GET", "/api/items", operator=_make_operator("tok")
        )

    assert result == {"items": [1, 2, 3]}
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_rejects_oversize_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The non-idempotent path enforces the same cap as ``_request_json``."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    oversize_invalid_json = b"{ not valid json " + b"z" * 4096

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.post("/api/sessions").respond(
            200,
            content=oversize_invalid_json,
            headers={"content-type": "application/json"},
        )
        with pytest.raises(ResponseTooLargeError):
            await conn._post_json(
                target,
                "/api/sessions",
                operator=_make_operator("tok"),
                json={"provider": "Local"},
            )

    assert route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_under_cap_returns_parsed_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An under-cap non-idempotent response parses unchanged (regression guard)."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/widget").respond(200, json={"value": "vm-42"})
        result = await conn._post_json(
            target, "/api/widget", operator=_make_operator("tok"), json={"n": 1}
        )

    assert result == {"value": "vm-42"}
    await conn.aclose()


# ---------------------------------------------------------------------------
# Content-encoded bodies decode exactly once through the byte cap
# (regression guard for #3459 / fix #3521)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_request_json_gzip_encoded_response_decodes_once_regression_3459() -> None:
    """A ``Content-Encoding: gzip`` GET body decodes once and parses (#3459 guard).

    #3459 (the S09 body-size cap) buffered the cap loop's chunks from
    :meth:`httpx.Response.aiter_bytes`, which yields **already-decoded** bytes,
    then re-materialised the response with the plaintext body still under the
    upstream ``Content-Encoding: gzip`` header — so httpx decoded a second time
    on first content access and raised
    ``httpx.DecodingError: Error -3 while decompressing data: incorrect header
    check``. Every ingested/typed HTTP read of a compressing vendor broke.
    This models a vCenter 8.x target behind an ingested ``vmware-rest``
    connector that gzips its response; the cap loop now keeps the decoded bytes
    and drops the ``Content-Encoding`` header, so the body decodes exactly once
    and parses.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target()

    payload = {"value": [{"vm": "vm-101", "name": "web-01"}, {"vm": "vm-102"}]}
    compressed = gzip.compress(json.dumps(payload).encode())

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/inventory").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        result = await conn._request_json(
            target, "GET", "/api/inventory", operator=_make_operator("tok")
        )

    assert result == payload
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_gzip_encoded_response_decodes_once() -> None:
    """The non-idempotent path also decodes a gzip body exactly once (#3459 guard)."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    payload = {"value": "session-token-shape"}
    compressed = gzip.compress(json.dumps(payload).encode())

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/sessions").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        result = await conn._post_json(
            target,
            "/api/sessions",
            operator=_make_operator("tok"),
            json={"provider": "Local"},
        )

    assert result == payload
    await conn.aclose()


@pytest.mark.asyncio
async def test_request_json_deflate_encoded_response_decodes_once() -> None:
    """A ``Content-Encoding: deflate`` body decodes once and parses (#3459 guard)."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    payload = {"value": [{"id": "obj-1"}, {"id": "obj-2"}]}
    compressed = zlib.compress(json.dumps(payload).encode())

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "deflate"},
        )
        result = await conn._request_json(
            target, "GET", "/api/items", operator=_make_operator("tok")
        )

    assert result == payload
    await conn.aclose()


@pytest.mark.asyncio
async def test_request_json_rejects_oversize_compressed_body_by_content_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The compressed-transfer ceiling refuses a body by its ``Content-Length``.

    This tests the ceiling on bytes on the wire. A gzip body whose
    *compressed* ``Content-Length`` exceeds the cap is refused before its
    body is read, and the rejection quotes that compressed length.
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 8)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    compressed = gzip.compress(json.dumps({"value": [1, 2, 3]}).encode())
    assert len(compressed) > 8  # compressed length is what must trip the cap

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/inventory").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await conn._request_json(
                target, "GET", "/api/inventory", operator=_make_operator("tok")
            )

    assert "Content-Length" in str(exc_info.value)
    assert "bytes on the wire" in str(exc_info.value)
    assert str(len(compressed)) in str(exc_info.value)
    assert route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_request_json_rejects_compression_bomb_by_decoded_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A small gzip body that expands past the cap is refused (decoded ceiling).

    The compressed body is far under the cap, so the transfer ceiling and the
    ``Content-Length`` fast-reject both pass. Only the decoded-size ceiling
    can stop it. The decoded body would be ``"x" * 64 KiB`` - well over the
    1 KiB cap - and is not valid JSON, so a parse would not raise the cap error.
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    compressed = gzip.compress(b"x" * 65536)
    assert len(compressed) < 1024  # passes the compressed ceiling

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/inventory").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await conn._request_json(
                target, "GET", "/api/inventory", operator=_make_operator("tok")
            )

    assert "cap on decoded bytes" in str(exc_info.value)
    assert "Content-Length" not in str(exc_info.value)
    assert route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_post_json_rejects_compression_bomb_by_decoded_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The non-idempotent path has the same decoded-size ceiling."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    compressed = zlib.compress(b"y" * 65536)

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/sessions").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "deflate"},
        )
        with pytest.raises(ResponseTooLargeError):
            await conn._post_json(
                target,
                "/api/sessions",
                operator=_make_operator("tok"),
                json={"provider": "Local"},
            )
    await conn.aclose()


@pytest.mark.asyncio
async def test_send_traced_rejects_oversize_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A typed connector's own request has the same byte cap as ``_post_json``."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.delete("/api/vm/vm-1").respond(
            200, content=b"{ not json " + b"x" * 4096, headers={"content-type": "application/json"}
        )
        client = await conn._http_client(target)
        with pytest.raises(ResponseTooLargeError):
            await conn._send_traced(client, "DELETE", "/api/vm/vm-1", headers={})

    assert route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_send_traced_rejects_compression_bomb_by_decoded_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A small deflate body that expands past the cap is refused while it is read."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    conn = _ConcreteHttpConnector()
    target = _make_target()

    compressed = zlib.compress(b"y" * 65536)
    assert len(compressed) < 1024

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/vm").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "deflate"},
        )
        client = await conn._http_client(target)
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await conn._send_traced(client, "POST", "/api/vm", headers={}, json={"name": "w"})

    assert "cap on decoded bytes" in str(exc_info.value)
    await conn.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("encoding_headers", "body"),
    [
        ([("content-encoding", "gzip, gzip")], gzip.compress(gzip.compress(b'{"ok": true}'))),
        (
            [("content-encoding", "gzip"), ("content-encoding", "deflate")],
            zlib.compress(gzip.compress(b'{"ok": true}')),
        ),
    ],
)
async def test_send_traced_rejects_stacked_content_codings(
    encoding_headers: list[tuple[str, str]], body: bytes
) -> None:
    """An answer that names two codings, in one header or in two, is refused unread."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/vm").respond(
            200, content=body, headers=[("content-type", "application/json"), *encoding_headers]
        )
        client = await conn._http_client(target)
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await conn._send_traced(client, "POST", "/api/vm", headers={}, json={"name": "w"})

    assert "at most one" in str(exc_info.value)
    await conn.aclose()


@pytest.mark.asyncio
async def test_send_traced_returns_an_error_answer_as_it_is() -> None:
    """Under the cap, the answer comes back unchanged and unchecked: the caller reads the status."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.post("/api/vm").respond(
            503,
            content=gzip.compress(b'{"error": "busy"}'),
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        client = await conn._http_client(target)
        resp = await conn._send_traced(client, "POST", "/api/vm", headers={}, json={"name": "w"})

    assert resp.status_code == 503
    assert resp.json() == {"error": "busy"}
    await conn.aclose()


class _CountingChunkStream(httpx.AsyncByteStream):
    """Send a body in fixed chunks, with no Content-Length, and count the reads."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            self.sent += 1
            yield chunk


def _split(data: bytes, size: int) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data), size)]


@pytest.mark.asyncio
async def test_capped_read_counts_wire_chunks_that_decode_to_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bytes after the end of a gzip stream decode to nothing but still count.

    The decoded body is only ``{}``, so the decoded ceiling never fires. The
    wire ceiling must stop the read once the raw bytes pass the cap, before
    the rest of the padding is read.
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    wire = gzip.compress(b"{}") + b"\0" * 5000
    stream = _CountingChunkStream(_split(wire, 256))

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(
            200,
            stream=stream,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        async with httpx.AsyncClient(base_url="https://vcenter.example.com") as client:
            with pytest.raises(ResponseTooLargeError) as exc_info:
                await http_adapter._read_capped_json_response(client, "GET", "/api/items")

    assert "cap on bytes on the wire" in str(exc_info.value)
    assert stream.sent == 1024 // 256 + 1
    assert stream.sent < len(stream.chunks)


@pytest.mark.asyncio
async def test_capped_read_stops_a_chunked_compression_bomb_early(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bomb sent in several chunks is refused before its last chunk is read.

    The decoded total passes the cap after a few chunks, so the rest of the
    body is never read and never decoded.
    """
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 64 * 1024)
    wire = zlib.compress(b"z" * (16 * 1024 * 1024))
    assert len(wire) < 64 * 1024  # passes the wire ceiling
    stream = _CountingChunkStream(_split(wire, 64))
    assert len(stream.chunks) > 100

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(
            200,
            stream=stream,
            headers={"content-type": "application/json", "content-encoding": "deflate"},
        )
        async with httpx.AsyncClient(base_url="https://vcenter.example.com") as client:
            with pytest.raises(ResponseTooLargeError):
                await http_adapter._read_capped_json_response(client, "GET", "/api/items")

    assert stream.sent < len(stream.chunks) // 4


@pytest.mark.asyncio
async def test_capped_read_refuses_two_content_codings_before_reading() -> None:
    """A body that is gzipped twice is refused, and no body byte is read.

    httpx would decode both layers of one wire chunk in a single step, before
    the decoded-size check runs, so MEHO accepts at most one coding.
    """
    wire = gzip.compress(gzip.compress(b"{}"))
    stream = _CountingChunkStream([wire])

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(
            200,
            stream=stream,
            headers={"content-type": "application/json", "content-encoding": "gzip, gzip"},
        )
        async with httpx.AsyncClient(base_url="https://vcenter.example.com") as client:
            with pytest.raises(ResponseTooLargeError) as exc_info:
                await http_adapter._read_capped_json_response(client, "GET", "/api/items")

    assert "at most one" in str(exc_info.value)
    assert stream.sent == 0


@pytest.mark.asyncio
async def test_capped_read_keeps_an_unknown_content_coding() -> None:
    """A coding that httpx does not know is not decoded, so its header stays."""
    body = b"\x00\x01opaque"

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(
            200,
            content=body,
            headers={"content-encoding": "x-vendor-pack"},
        )
        async with httpx.AsyncClient(base_url="https://vcenter.example.com") as client:
            resp = await http_adapter._read_capped_json_response(client, "GET", "/api/items")

    assert resp.content == body
    assert resp.headers["content-encoding"] == "x-vendor-pack"
    assert resp.headers["content-length"] == str(len(body))


@pytest.mark.asyncio
async def test_capped_read_drops_encoding_headers_after_decoding() -> None:
    """An under-cap gzip body is returned decoded, without stale encoding headers.

    A stale ``Content-Length`` would be the compressed size, and a kept
    ``Content-Encoding`` would make a second read decode plain bytes again.
    """
    body = json.dumps({"value": list(range(20))}).encode()
    compressed = gzip.compress(body)

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.get("/api/items").respond(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )
        async with httpx.AsyncClient(base_url="https://vcenter.example.com") as client:
            resp = await http_adapter._read_capped_json_response(client, "GET", "/api/items")

    assert resp.content == body
    assert "content-encoding" not in resp.headers
    assert resp.headers.get("content-length") in (None, str(len(body)))
    assert resp.headers["content-type"] == "application/json"


@pytest.mark.asyncio
async def test_capped_read_keeps_encoding_headers_on_an_empty_body() -> None:
    """A HEAD answer has no body, so callers still see its Content-Encoding."""
    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        mock.head("/api/items").respond(
            200,
            headers={"content-encoding": "gzip", "content-length": "12345"},
        )
        async with httpx.AsyncClient(base_url="https://vcenter.example.com") as client:
            resp = await http_adapter._read_capped_json_response(client, "HEAD", "/api/items")

    assert resp.headers["content-encoding"] == "gzip"
    assert resp.headers["content-length"] == "12345"


# ---------------------------------------------------------------------------
# Retry behaviour — 5xx
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_5xx_on_get_retries_three_times_then_reraises() -> None:
    """5xx on GET triggers 3 retries (4 total calls) then re-raises."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        # Tenacity's wait_exponential would sleep for 0.5 / 1.0 / 2.0 s in
        # production. We override the wait to avoid slowing the test suite.
        route = mock.get("/api/vms").respond(503)

        from tenacity import wait_none

        with (
            patch.object(
                conn._request_json.retry,  # type: ignore[attr-defined]
                "wait",
                wait_none(),
            ),
            pytest.raises(httpx.HTTPStatusError) as exc_info,
        ):
            await conn._request_json(target, "GET", "/api/vms", operator=_make_operator("tok"))

    assert exc_info.value.response.status_code == 503
    assert route.call_count == 4  # 1 initial + 3 retries
    await conn.aclose()


# ---------------------------------------------------------------------------
# Retry behaviour — 4xx
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_4xx_does_not_retry() -> None:
    """4xx response is not retried — exactly one call, then re-raise."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/missing").respond(404)

        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            await conn._request_json(target, "GET", "/api/missing", operator=_make_operator("tok"))

    assert exc_info.value.response.status_code == 404
    assert route.call_count == 1
    await conn.aclose()


# ---------------------------------------------------------------------------
# Retry behaviour — ConnectError
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connect_error_retries_three_times() -> None:
    """ConnectError triggers 3 retries (4 total calls) then re-raises."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/vms").mock(side_effect=httpx.ConnectError("refused"))

        from tenacity import wait_none

        with (
            patch.object(
                conn._request_json.retry,  # type: ignore[attr-defined]
                "wait",
                wait_none(),
            ),
            pytest.raises(httpx.ConnectError),
        ):
            await conn._request_json(target, "GET", "/api/vms", operator=_make_operator("tok"))

    assert route.call_count == 4
    await conn.aclose()


# ---------------------------------------------------------------------------
# Idempotent-method guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_non_idempotent_method_raises_value_error() -> None:
    """_request_json raises ValueError immediately for non-idempotent verbs."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    with pytest.raises(ValueError, match="idempotent"):
        await conn._request_json(target, "POST", "/api/vms", operator=_make_operator("tok"))

    await conn.aclose()


@pytest.mark.asyncio
async def test_non_idempotent_method_lowercase_also_raises() -> None:
    """Method normalised to uppercase before guard — 'post' is rejected."""
    conn = _ConcreteHttpConnector()
    target = _make_target()

    with pytest.raises(ValueError):
        await conn._request_json(target, "post", "/api/vms", operator=_make_operator("tok"))

    await conn.aclose()


# ---------------------------------------------------------------------------
# Per-target client pooling
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_same_target_reuses_client() -> None:
    """Two calls to the same target return the same httpx.AsyncClient instance."""
    conn = _ConcreteHttpConnector()
    target = _make_target(name="vc-01")

    client_a = await conn._http_client(target)
    client_b = await conn._http_client(target)

    assert client_a is client_b
    await conn.aclose()


@pytest.mark.asyncio
async def test_different_targets_get_different_clients() -> None:
    """Each distinct target gets its own httpx.AsyncClient."""
    conn = _ConcreteHttpConnector()
    target_a = _make_target(name="vc-01", host="vc01.example.com", target_id="aaaa")
    target_b = _make_target(name="vc-02", host="vc02.example.com", target_id="bbbb")

    client_a = await conn._http_client(target_a)
    client_b = await conn._http_client(target_b)

    assert client_a is not client_b
    # Pool is keyed on the tenant-unique ``(tenant_id, id)`` tuple plus the
    # ``verify_tls`` dimension (stubs default to verify_tls=True).
    assert conn._client_cache_key(target_a) in conn._clients
    assert conn._client_cache_key(target_b) in conn._clients
    await conn.aclose()


@pytest.mark.asyncio
async def test_same_name_different_tenant_get_distinct_host_bound_clients() -> None:
    """Cross-tenant misrouting regression (evoila/meho#1682).

    Two targets both named ``prod-vcenter`` but owned by different
    tenants and pointing at different hosts must get *distinct* pooled
    clients, and a dispatch issued for tenant B must reach B's host —
    never tenant A's host-bound client. We assert on the resolved
    ``base_url`` of each pooled client (the host the request would be
    routed to), not merely dict identity, because the bug is a wrong
    *route*, not a shared object per se.
    """
    conn = _ConcreteHttpConnector()
    target_a = _make_target(
        name="prod-vcenter",
        host="vc-tenant-a.example.com",
        target_id="a-id",
        tenant_id="tenant-a",
    )
    target_b = _make_target(
        name="prod-vcenter",
        host="vc-tenant-b.example.com",
        target_id="b-id",
        tenant_id="tenant-b",
    )

    # Tenant A dispatches first — first-writer-wins would have bound the
    # name-keyed pool to A's host.
    client_a = await conn._http_client(target_a)
    # Tenant B's dispatch against its *own* same-named target.
    client_b = await conn._http_client(target_b)

    assert client_a is not client_b
    # The load-bearing assertion: B's client routes to B's host, A's to
    # A's host. Under the old name-keyed pool, client_b would be
    # client_a and this would resolve to vc-tenant-a.example.com.
    assert str(client_a.base_url) == "https://vc-tenant-a.example.com"
    assert str(client_b.base_url) == "https://vc-tenant-b.example.com"
    # Re-fetching B's client returns B's, not A's (no first-writer bleed).
    assert await conn._http_client(target_b) is client_b
    await conn.aclose()


# ---------------------------------------------------------------------------
# aclose
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_aclose_closes_all_clients_and_empties_pool() -> None:
    """aclose() calls .aclose() on every pooled client and clears the dict."""
    conn = _ConcreteHttpConnector()

    target_a = _make_target(name="t-a", host="a.example.com", target_id="id-a")
    target_b = _make_target(name="t-b", host="b.example.com", target_id="id-b")

    client_a = await conn._http_client(target_a)
    client_b = await conn._http_client(target_b)

    # Spy on aclose
    original_close_a = client_a.aclose
    original_close_b = client_b.aclose
    closed: list[str] = []

    async def _close_a() -> None:
        closed.append("t-a")
        await original_close_a()

    async def _close_b() -> None:
        closed.append("t-b")
        await original_close_b()

    client_a.aclose = _close_a  # type: ignore[method-assign]
    client_b.aclose = _close_b  # type: ignore[method-assign]

    await conn.aclose()

    assert set(closed) == {"t-a", "t-b"}
    assert conn._clients == {}


@pytest.mark.asyncio
async def test_aclose_idempotent_on_empty_pool() -> None:
    """aclose() on a fresh connector with no pooled clients is a no-op."""
    conn = _ConcreteHttpConnector()
    await conn.aclose()
    assert conn._clients == {}


# ---------------------------------------------------------------------------
# Per-target TLS trust — verify_tls wiring (evoila/meho#1774, #1781)
# ---------------------------------------------------------------------------


def test_insecure_ssl_context_field_ordering() -> None:
    """The module insecure context disables check_hostname before CERT_NONE.

    The acceptance criterion is the *field state*: ``check_hostname is
    False`` AND ``verify_mode == ssl.CERT_NONE``. That state is only
    reachable by setting ``check_hostname`` False first — assigning
    ``CERT_NONE`` while ``check_hostname`` is still enabled raises
    ``ValueError`` on Python 3.12, so a context that exhibits both is proof
    the ordering held.
    """
    from meho_backplane.connectors.adapters.http import _insecure_ssl_context

    ctx = _insecure_ssl_context()
    assert ctx.check_hostname is False
    assert ctx.verify_mode == ssl.CERT_NONE


def test_insecure_ssl_context_is_cached_at_module_scope() -> None:
    """Repeated calls return the same shared context (built once)."""
    from meho_backplane.connectors.adapters.http import (
        _INSECURE_SSL_CONTEXT,
        _insecure_ssl_context,
    )

    assert _insecure_ssl_context() is _insecure_ssl_context()
    assert _insecure_ssl_context() is _INSECURE_SSL_CONTEXT


@pytest.mark.asyncio
async def test_verify_tls_false_client_uses_insecure_context() -> None:
    """A verify_tls=False target's client presents the insecure context.

    Asserts on the live transport ``SSLContext`` (what goes on the wire):
    ``check_hostname is False``, ``verify_mode == CERT_NONE``, and that it
    is the module-cached instance — not a per-client rebuild.
    """
    from meho_backplane.connectors.adapters.http import _INSECURE_SSL_CONTEXT

    conn = _ConcreteHttpConnector()
    target = _make_target(name="self-signed-appliance", verify_tls=False)

    client = await conn._http_client(target)
    ctx = _client_ssl_context(client)

    assert ctx.check_hostname is False
    assert ctx.verify_mode == ssl.CERT_NONE
    assert ctx is _INSECURE_SSL_CONTEXT
    await conn.aclose()


@pytest.mark.asyncio
async def test_verify_tls_true_client_passes_no_verify_arg() -> None:
    """A verify_tls=True target builds the client with NO verify= kwarg.

    The byte-identical-to-today guarantee (evoila/meho#209): when
    verification is on we must not pass ``verify=`` at all, so httpx keeps
    its default ``verify=True`` and honours ``SSL_CERT_FILE``. We assert on
    the construction kwargs via a patched ``_SameOriginRedirectClient``
    (the shared-client class ``_http_client`` instantiates) so the proof is
    the *absence* of the argument, not merely an equivalent context.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target(name="verifying-target", verify_tls=True)

    with patch(
        "meho_backplane.connectors.adapters.http._SameOriginRedirectClient",
        wraps=_SameOriginRedirectClient,
    ) as mock_client:
        await conn._http_client(target)

    assert mock_client.call_count == 1
    _, kwargs = mock_client.call_args
    assert "verify" not in kwargs
    await conn.aclose()


@pytest.mark.asyncio
async def test_verify_tls_true_client_keeps_default_verification() -> None:
    """The verify_tls=True transport context verifies (CERT_REQUIRED + SNI).

    Complements the kwarg-absence assertion with the resulting wire state:
    a default httpx client verifies (``check_hostname`` on, ``verify_mode
    == CERT_REQUIRED``) — exactly the pre-#1781 behaviour.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target(name="verifying-target", verify_tls=True)

    client = await conn._http_client(target)
    ctx = _client_ssl_context(client)

    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    await conn.aclose()


@pytest.mark.asyncio
async def test_flipping_verify_tls_yields_distinct_client_not_served_stale() -> None:
    """Toggling verify_tls produces a different pool key and a fresh client.

    A PATCH that flips verify_tls must not be served the stale pooled
    client built under the previous flag (a client's ``verify`` is fixed at
    construction). Same target identity (tenant_id, id), different flag →
    distinct keys, distinct clients.
    """
    conn = _ConcreteHttpConnector()
    secure = _make_target(name="t", target_id="same-id", tenant_id="same-tenant", verify_tls=True)
    insecure = _make_target(
        name="t", target_id="same-id", tenant_id="same-tenant", verify_tls=False
    )

    client_secure = await conn._http_client(secure)
    client_insecure = await conn._http_client(insecure)

    assert client_secure is not client_insecure
    # Distinct pool keys, sharing the (tenant_id, id) prefix.
    key_secure = conn._client_cache_key(secure)
    key_insecure = conn._client_cache_key(insecure)
    assert key_secure != key_insecure
    assert key_secure[:2] == key_insecure[:2] == ("same-tenant", "same-id")
    # The insecure client really is insecure; the secure one really verifies.
    assert _client_ssl_context(client_insecure).verify_mode == ssl.CERT_NONE
    assert _client_ssl_context(client_secure).verify_mode == ssl.CERT_REQUIRED
    # Re-fetching the secure target returns the original secure client,
    # never the insecure one minted in between.
    assert await conn._http_client(secure) is client_secure
    await conn.aclose()


@pytest.mark.asyncio
async def test_same_id_different_tenant_distinct_clients_with_verify_tls() -> None:
    """The (tenant_id, id) prefix still isolates tenants after the append.

    Two targets sharing an ``id`` but owned by different tenants (and
    pointing at different hosts) get distinct host-bound clients even when
    both carry the same verify_tls value — the appended dimension never
    collapses the tenant prefix (evoila/meho#1682/#1642).
    """
    conn = _ConcreteHttpConnector()
    target_a = _make_target(
        name="prod", host="a.example.com", target_id="shared-id", tenant_id="tenant-a"
    )
    target_b = _make_target(
        name="prod", host="b.example.com", target_id="shared-id", tenant_id="tenant-b"
    )

    client_a = await conn._http_client(target_a)
    client_b = await conn._http_client(target_b)

    assert client_a is not client_b
    assert str(client_a.base_url) == "https://a.example.com"
    assert str(client_b.base_url) == "https://b.example.com"
    assert conn._client_cache_key(target_a) != conn._client_cache_key(target_b)
    await conn.aclose()


def test_extra_cache_dimensions_defaults_to_verify_tls_true_unpinned() -> None:
    """A target missing verify_tls/tls_ca_pin defaults to ``(True, "", base_url)``.

    Guards the ``getattr`` fallbacks so a duck-typed double or a
    pre-migration row defaults to verification on and no pin — never
    silently insecure, never a spurious pin. The pin slot is the empty
    string when unpinned; the trailing slot is the resolved ``_base_url``
    (evoila/meho#2873) — ``https://h`` here: no ``extras``, so the default
    ``https`` scheme, and port 443 is the scheme default so it is omitted.
    """
    conn = _ConcreteHttpConnector()
    without_attr = types.SimpleNamespace(
        name="legacy", host="h", port=443, id="i", tenant_id="t", auth_model="impersonation"
    )
    assert conn.extra_cache_dimensions(without_attr) == (True, "", "https://h")
    assert conn._client_cache_key(without_attr) == ("t", "i", "True", "", "https://h")


@pytest.mark.asyncio
async def test_scheme_change_yields_distinct_client_not_served_stale() -> None:
    """A PATCH to ``extras.scheme`` rotates the pool entry (evoila/meho#2873).

    ``base_url`` is baked into the client at construction, so a warm pool
    built for the ``https`` default must not keep serving that client after
    a PATCH sets ``extras.scheme=http`` — the reported failure was a
    plain-HTTP target wedged behind a stale ``https`` client
    (``SSL: WRONG_VERSION_NUMBER``) forever. Same identity (tenant_id, id,
    host), different resolved scheme → distinct keys, distinct clients,
    distinct base_urls.
    """
    conn = _ConcreteHttpConnector()
    # Same host and port on both — only the resolved scheme differs, so the
    # key rotation is attributable to the scheme alone.
    https = _make_target(
        name="t", host="h.example.com", port=8080, target_id="same-id", tenant_id="same-tenant"
    )
    http = _make_target(
        name="t",
        host="h.example.com",
        port=8080,
        target_id="same-id",
        tenant_id="same-tenant",
        extras={"scheme": "http"},
    )

    client_https = await conn._http_client(https)
    client_http = await conn._http_client(http)

    assert client_https is not client_http
    assert str(client_https.base_url) == "https://h.example.com:8080"
    assert str(client_http.base_url) == "http://h.example.com:8080"
    key_https = conn._client_cache_key(https)
    key_http = conn._client_cache_key(http)
    assert key_https != key_http
    # The (tenant_id, id) tenant-isolation prefix is untouched by the append.
    assert key_https[:2] == key_http[:2] == ("same-tenant", "same-id")
    # Re-fetching the https target returns the original https client, never
    # the http one minted after the scheme PATCH.
    assert await conn._http_client(https) is client_https
    await conn.aclose()


def test_host_or_port_change_rotates_pool_key() -> None:
    """Host/port changes rotate the pool key too — the wider #2873 staleness.

    ``base_url`` folds in ``host`` and ``port`` as well as scheme, so a PATCH
    moving a target to a new host (or a non-default port) is not served the
    client bound to the old origin. Same identity (tenant_id, id), different
    host — and same identity + host, different port — both yield distinct
    keys.
    """
    conn = _ConcreteHttpConnector()
    host_a = _make_target(host="a.example.com", target_id="id", tenant_id="ten")
    host_b = _make_target(host="b.example.com", target_id="id", tenant_id="ten")
    assert conn._client_cache_key(host_a) != conn._client_cache_key(host_b)

    port_default = _make_target(host="h.example.com", port=443, target_id="id", tenant_id="ten")
    port_moved = _make_target(host="h.example.com", port=8443, target_id="id", tenant_id="ten")
    assert conn._client_cache_key(port_default) != conn._client_cache_key(port_moved)


@pytest.mark.asyncio
async def test_invalid_scheme_fails_loud_not_served_stale() -> None:
    """An invalid ``extras.scheme`` on a warm pool fails loud (evoila/meho#2873).

    Before #2873 the pool key ignored the scheme, so a PATCH to a garbage
    ``extras.scheme`` left the key unchanged and the stale ``https`` client
    kept serving silently. Now the key derivation resolves ``_base_url``,
    whose ``_effective_scheme`` raises on an unrecognised scheme — the same
    fail-loud contract the fresh-client path already had (#2599), extended
    to the warm-pool case.
    """
    conn = _ConcreteHttpConnector()
    valid = _make_target(host="h.example.com", target_id="id", tenant_id="ten")
    client_valid = await conn._http_client(valid)

    bad = _make_target(
        host="h.example.com", target_id="id", tenant_id="ten", extras={"scheme": "htp"}
    )
    with pytest.raises(ValueError, match=r"invalid.*extras\.scheme"):
        conn._client_cache_key(bad)
    with pytest.raises(ValueError, match=r"invalid.*extras\.scheme"):
        await conn._http_client(bad)

    # The stale client was never poisoned or evicted; only the valid entry
    # remains, and the valid target still resolves to it.
    assert list(conn._clients.values()) == [client_valid]
    assert await conn._http_client(valid) is client_valid
    await conn.aclose()


def test_prometheus_base_url_override_rotates_pool_key() -> None:
    """Prometheus's ``_base_url`` override participates in the pool key (#2873).

    The reported repro: a Prometheus target registered plain-HTTP, then
    PATCHed ``extras.scheme=http``. Keying on the polymorphically resolved
    :meth:`PrometheusConnector._base_url` (which honours the override's
    ``http``/``https`` selection) rotates the entry so the ``http`` client is
    built instead of the stale ``https`` one being served.
    """
    conn = PrometheusConnector()
    https = _make_target(host="prom.example.com", port=9090, target_id="id", tenant_id="ten")
    http = _make_target(
        host="prom.example.com",
        port=9090,
        target_id="id",
        tenant_id="ten",
        extras={"scheme": "http"},
    )
    assert conn._base_url(https) == "https://prom.example.com:9090"
    assert conn._base_url(http) == "http://prom.example.com:9090"
    assert conn._client_cache_key(https) != conn._client_cache_key(http)


def test_loki_base_url_override_rotates_pool_key() -> None:
    """Loki's default-``http`` ``_base_url`` override drives the key (#2873).

    Loki defaults to plaintext ``http`` and opts into ``https`` via
    ``extras.scheme=https``. This is exactly the case a naive
    ``_effective_scheme``-only key would miss: the base helper maps both
    ``scheme``-absent and ``scheme=https`` to ``https``, yet Loki's override
    resolves them to different URLs (``http`` vs ``https``). Keying on the
    polymorphic ``_base_url`` captures the flip; asserting the base
    ``_effective_scheme`` collision documents why the seam is load-bearing.
    """
    conn = LokiConnector()
    default_http = _make_target(host="loki.example.com", port=3100, target_id="id", tenant_id="ten")
    opt_https = _make_target(
        host="loki.example.com",
        port=3100,
        target_id="id",
        tenant_id="ten",
        extras={"scheme": "https"},
    )
    # The subclass override flips the URL scheme...
    assert conn._base_url(default_http) == "http://loki.example.com:3100"
    assert conn._base_url(opt_https) == "https://loki.example.com:3100"
    # ...while the base helper would have collapsed both to ``https`` —
    # which is precisely why the key must read the resolved URL, not the
    # base scheme.
    assert _effective_scheme(default_http) == _effective_scheme(opt_https) == "https"
    assert conn._client_cache_key(default_http) != conn._client_cache_key(opt_https)


# ---------------------------------------------------------------------------
# Per-target CA-pin — tls_ca_pin secure supersession (evoila/meho#1784)
# ---------------------------------------------------------------------------
#
# The CA-pin is the *secure* path: it must trust the pinned CA while
# KEEPING CERT_REQUIRED + check_hostname (vs verify_tls=false, which drops
# both). These tests prove that property three ways: (1) the built context's
# field state, (2) a real in-memory TLS handshake that succeeds against a
# cert chaining to the pin and FAILS CLOSED against one that does not / a
# hostname mismatch, and (3) precedence + cache-key wiring.


def _gen_ca() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Generate a self-signed CA keypair + certificate."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "meho-test-ca")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=1))
        .not_valid_after(_dt.datetime.now(_dt.UTC) + _dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _gen_leaf(
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    hostname: str,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Generate a leaf cert for *hostname* signed by the given CA."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=1))
        .not_valid_after(_dt.datetime.now(_dt.UTC) + _dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _key_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def _tls_handshake_error(
    client_ctx: ssl.SSLContext,
    server_cert: x509.Certificate,
    server_key: rsa.RSAPrivateKey,
    server_hostname: str,
) -> ssl.SSLError | None:
    """Run one in-memory TLS handshake; return the client-side error or None.

    Drives a real client/server TLS handshake over a connected socketpair:
    the server presents *server_cert*, the client verifies using
    *client_ctx* with ``server_hostname`` as the SNI / hostname-check name.
    Returns the :exc:`ssl.SSLError` the client raised, or ``None`` when the
    handshake completed (i.e. the cert was trusted and the hostname
    matched). Files the server cert/key into a tmp via in-memory PEM so the
    stdlib server context can load them.
    """
    import tempfile

    csock, ssock = _socket.socketpair()
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as cf:
        cf.write(server_cert.public_bytes(serialization.Encoding.PEM))
        cf.write(_key_pem(server_key))
        chain_path = cf.name
    server_ctx.load_cert_chain(chain_path)

    client_err: list[ssl.SSLError] = []

    def _serve() -> None:
        try:
            with server_ctx.wrap_socket(ssock, server_side=True) as tls:
                tls.recv(16)
        except (ssl.SSLError, OSError):
            pass

    t = _threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        with client_ctx.wrap_socket(csock, server_hostname=server_hostname) as tls:
            tls.send(b"ok")
    except ssl.SSLError as exc:
        client_err.append(exc)
    finally:
        t.join(timeout=5)
        csock.close()
    return client_err[0] if client_err else None


def test_ca_pinned_context_keeps_cert_required_and_check_hostname() -> None:
    """The CA-pin context trusts the pin but KEEPS CERT_REQUIRED + hostname.

    This is the whole point vs verify_tls=false: load_verify_locations
    does not touch check_hostname or verify_mode, so the secure defaults
    of create_default_context survive — verification stays ON, now also
    trusting the pinned CA.
    """
    _ca_key, ca_cert = _gen_ca()
    ctx = _build_ca_pinned_ssl_context(_pem(ca_cert))

    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    # The pinned CA is actually in the context's trust store.
    loaded_subjects = {tuple(sorted(d["subject"][0])) for d in ctx.get_ca_certs()}
    assert ("commonName", "meho-test-ca") in {s for subj in loaded_subjects for s in subj}


def test_ca_pinned_context_trusts_chaining_cert() -> None:
    """A cert chaining to the pinned CA + matching hostname handshakes OK."""
    ca_key, ca_cert = _gen_ca()
    leaf_key, leaf_cert = _gen_leaf(ca_key, ca_cert, "appliance.lab.internal")
    ctx = _build_ca_pinned_ssl_context(_pem(ca_cert))

    err = _tls_handshake_error(ctx, leaf_cert, leaf_key, "appliance.lab.internal")
    assert err is None, f"expected trust, got {err!r}"


def test_ca_pinned_context_fails_closed_on_non_chaining_cert() -> None:
    """A cert NOT chaining to the pinned CA fails verification (fail closed).

    Acceptance criterion: the pin trusts exactly its CA — an unrelated
    self-signed cert (a MITM presenting any cert) is rejected, because
    CERT_REQUIRED is kept.
    """
    _ca_key, ca_cert = _gen_ca()
    ctx = _build_ca_pinned_ssl_context(_pem(ca_cert))
    # A different CA's leaf — does not chain to the pinned CA.
    other_ca_key, other_ca_cert = _gen_ca()
    rogue_key, rogue_cert = _gen_leaf(other_ca_key, other_ca_cert, "appliance.lab.internal")

    err = _tls_handshake_error(ctx, rogue_cert, rogue_key, "appliance.lab.internal")
    assert err is not None
    assert "CERTIFICATE_VERIFY_FAILED" in str(err)


def test_ca_pinned_context_fails_closed_on_hostname_mismatch() -> None:
    """A cert that chains to the pin but for the WRONG hostname fails closed.

    Acceptance criterion: check_hostname stays ON, so a cert legitimately
    signed by the pinned CA but issued for a different name is still
    rejected — the pin does not turn hostname checking off.
    """
    ca_key, ca_cert = _gen_ca()
    # Leaf is for "real.lab.internal" but we connect expecting "evil.lab.internal".
    leaf_key, leaf_cert = _gen_leaf(ca_key, ca_cert, "real.lab.internal")
    ctx = _build_ca_pinned_ssl_context(_pem(ca_cert))

    err = _tls_handshake_error(ctx, leaf_cert, leaf_key, "evil.lab.internal")
    assert err is not None
    # Hostname-mismatch surfaces as a CertificateError (a subclass of SSLError).
    assert "hostname" in str(err).lower() or "CERTIFICATE_VERIFY_FAILED" in str(err)


@pytest.mark.asyncio
async def test_ca_pin_takes_precedence_over_verify_tls_false() -> None:
    """CA-pin wins over verify_tls=false: the client verifies (secure path).

    The connector should never silently honour verify_tls=false when a pin
    is set (the API rejects that combo, but the connector defends in depth):
    a target carrying both builds the CA-pinned, verifying context — NOT
    the insecure one.
    """
    from meho_backplane.connectors.adapters.http import _INSECURE_SSL_CONTEXT

    _ca_key, ca_cert = _gen_ca()
    conn = _ConcreteHttpConnector()
    target = _make_target(name="pinned-and-insecure", verify_tls=False, tls_ca_pin=_pem(ca_cert))

    client = await conn._http_client(target)
    ctx = _client_ssl_context(client)

    assert ctx is not _INSECURE_SSL_CONTEXT
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    await conn.aclose()


@pytest.mark.asyncio
async def test_ca_pin_client_uses_verifying_context() -> None:
    """A pinned target's pooled client presents a verifying context."""
    _ca_key, ca_cert = _gen_ca()
    conn = _ConcreteHttpConnector()
    target = _make_target(name="pinned", tls_ca_pin=_pem(ca_cert))

    client = await conn._http_client(target)
    ctx = _client_ssl_context(client)

    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    await conn.aclose()


def test_ca_pin_digest_is_stable_and_distinguishes_pins() -> None:
    """The pin digest is deterministic, empty for no-pin, and pin-specific."""
    _ca_key_a, ca_a = _gen_ca()
    _ca_key_b, ca_b = _gen_ca()
    pem_a, pem_b = _pem(ca_a), _pem(ca_b)

    assert _ca_pin_digest(None) == ""
    assert _ca_pin_digest("") == ""
    assert _ca_pin_digest(pem_a) == _ca_pin_digest(pem_a)
    assert _ca_pin_digest(pem_a) != _ca_pin_digest(pem_b)


@pytest.mark.asyncio
async def test_changing_ca_pin_yields_distinct_client_not_served_stale() -> None:
    """Rotating the pin produces a different pool key and a fresh client.

    A PATCH that rotates tls_ca_pin must not be served the stale pooled
    client built against the previous pin (a client's verify context is
    fixed at construction). Same target identity, different pin → distinct
    keys, distinct clients, with the (tenant_id, id) prefix preserved.
    """
    _ka, ca_a = _gen_ca()
    _kb, ca_b = _gen_ca()
    conn = _ConcreteHttpConnector()
    pin_a = _make_target(name="t", target_id="id", tenant_id="ten", tls_ca_pin=_pem(ca_a))
    pin_b = _make_target(name="t", target_id="id", tenant_id="ten", tls_ca_pin=_pem(ca_b))

    client_a = await conn._http_client(pin_a)
    client_b = await conn._http_client(pin_b)

    assert client_a is not client_b
    key_a = conn._client_cache_key(pin_a)
    key_b = conn._client_cache_key(pin_b)
    assert key_a != key_b
    assert key_a[:2] == key_b[:2] == ("ten", "id")
    # Re-fetching the first pin returns the original client, not the second.
    assert await conn._http_client(pin_a) is client_a
    await conn.aclose()


@pytest.mark.asyncio
async def test_same_pin_different_tenant_distinct_clients() -> None:
    """The (tenant_id, id) prefix still isolates tenants with the same pin.

    Two targets sharing an id and the SAME pinned CA but owned by different
    tenants (pointing at different hosts) get distinct host-bound clients —
    the pin dimension never collapses the tenant prefix (#1682/#1642).
    """
    _ka, ca = _gen_ca()
    pin = _pem(ca)
    conn = _ConcreteHttpConnector()
    target_a = _make_target(
        name="prod", host="a.example.com", target_id="shared", tenant_id="ten-a", tls_ca_pin=pin
    )
    target_b = _make_target(
        name="prod", host="b.example.com", target_id="shared", tenant_id="ten-b", tls_ca_pin=pin
    )

    client_a = await conn._http_client(target_a)
    client_b = await conn._http_client(target_b)

    assert client_a is not client_b
    assert str(client_a.base_url) == "https://a.example.com"
    assert str(client_b.base_url) == "https://b.example.com"
    assert conn._client_cache_key(target_a) != conn._client_cache_key(target_b)
    await conn.aclose()


@pytest.mark.asyncio
async def test_unpinned_verifying_target_still_passes_no_verify_arg() -> None:
    """An unpinned verify_tls=True target still builds with NO verify= kwarg.

    The #1784 pin dimension must not regress the #209 byte-identical
    guarantee: with no pin and verification on, no verify= argument is
    passed, so httpx keeps its default and honours SSL_CERT_FILE.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target(name="plain", verify_tls=True, tls_ca_pin=None)

    with patch(
        "meho_backplane.connectors.adapters.http._SameOriginRedirectClient",
        wraps=_SameOriginRedirectClient,
    ) as mock_client:
        await conn._http_client(target)

    assert mock_client.call_count == 1
    _, kwargs = mock_client.call_args
    assert "verify" not in kwargs
    await conn.aclose()


# ---------------------------------------------------------------------------
# Same-origin redirect policy
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pooled_client_follows_same_origin_trailing_slash_301() -> None:
    """A legitimate same-origin trailing-slash 301 on session-create succeeds.

    Models the NSX/VCF ``POST /api/session`` -> ``/api/session/`` vendor
    canonicalisation: the appliance answers the credential POST with a 301
    to the trailing-slash form on the *same* origin. The shared client must
    still reach the canonical endpoint (and so establish the session) — the
    L11 fix must not break this path. httpx downgrades a 301'd POST to GET
    per RFC, so the canonical handler answers a GET.
    """
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        if request.url.path == "/api/session":
            return httpx.Response(301, headers={"Location": "/api/session/"})
        return httpx.Response(200, headers={"X-XSRF-TOKEN": "session-tok"}, json={"ok": True})

    transport = httpx.MockTransport(handler)
    async with _SameOriginRedirectClient(
        base_url="https://nsx.example.com",
        transport=transport,
    ) as client:
        resp = await client.post(
            "/api/session",
            data={"j_username": "admin", "j_password": "s3cr3t"},
        )

    assert resp.status_code == 200
    assert resp.headers.get("X-XSRF-TOKEN") == "session-tok"
    # Both hops were issued: the initial POST and the followed same-origin GET.
    assert seen == [("POST", "/api/session"), ("GET", "/api/session/")]


@pytest.mark.asyncio
async def test_pooled_client_refuses_cross_origin_redirect_and_drops_creds() -> None:
    """A cross-origin 3xx is NOT followed; no auth header or body leaks.

    The open-redirect SSRF / auth-token-forwarding case (L11): a malicious
    or misconfigured appliance answers the credential POST with a redirect
    to an attacker host. The shared client must refuse to replay the request
    off-origin, so neither the NSX ``X-XSRF-TOKEN`` header, the
    ``Authorization`` header, nor the login form body ever reaches the
    attacker origin.
    """
    reached: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        reached.append(request)
        if request.url.host == "nsx.example.com":
            # 308 preserves method + body across the hop, so if the client
            # wrongly followed it the credential body would be replayed.
            return httpx.Response(
                308, headers={"Location": "https://attacker.example.com/api/session"}
            )
        return httpx.Response(200, json={"pwned": True})

    transport = httpx.MockTransport(handler)
    async with _SameOriginRedirectClient(
        base_url="https://nsx.example.com",
        transport=transport,
    ) as client:
        resp = await client.post(
            "/api/session",
            data={"j_username": "admin", "j_password": "s3cr3t"},
            headers={"X-XSRF-TOKEN": "leaky-token", "Authorization": "Bearer leaky-jwt"},
        )

    # The redirect was returned unfollowed — the caller sees the 3xx itself.
    assert resp.status_code == 308
    # Exactly one request was issued, and it never left the legitimate origin.
    assert len(reached) == 1
    assert reached[0].url.host == "nsx.example.com"
    # The attacker host was never contacted, so no secret crossed the origin.
    assert all(r.url.host == "nsx.example.com" for r in reached)


@pytest.mark.asyncio
async def test_cross_origin_redirect_warning_strips_url_query() -> None:
    """The cross-origin-redirect WARNING logs the host name of the request only.

    A guest-transfer / session URL carries a one-time ticket in its query
    string. When such a URL draws a cross-origin 3xx, the refusal WARNING
    names only the host name, never the path or the query.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://attacker.example.com/steal"})

    transport = httpx.MockTransport(handler)
    async with _SameOriginRedirectClient(
        base_url="https://vc.example.com",
        transport=transport,
    ) as client:
        with capture_logs() as captured:
            resp = await client.get("/guestFile?id=1&token=abc&api_key=SEKRIT")

    assert resp.status_code == 302
    warning = next(
        e for e in captured if e["event"] == "connector_redirect_not_followed_cross_origin"
    )
    # Only the host name is logged: no path, no query, no ticket.
    assert warning["from_url"] == "vc.example.com"
    assert "SEKRIT" not in repr(captured)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("https://other.example.com/PATHMARK/deep?q=QUERYMARK#FRAGMARK", "other.example.com"),
        # The user part is built from pieces so no full credential URL is in the file.
        (
            "https://" + "USERMARK" + ":" + "PASSMARK" + "@other.example.com:8443/x",
            "other.example.com",
        ),
        ("https://other.example.com", "other.example.com"),
        ("//other.example.com/PATHMARK?q=QUERYMARK", "other.example.com"),
        # httpx keeps a backslash and the text after it in the host part.
        ("https://other.example.com\\PATHMARK?q=QUERYMARK", "<unparseable-location>"),
    ],
)
async def test_cross_origin_redirect_warning_logs_location_host_only(
    location: str, expected: str
) -> None:
    """The warning holds the host name of Location, or one fixed mark, nothing else."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": location})

    async with _SameOriginRedirectClient(
        base_url="https://vc.example.com", transport=httpx.MockTransport(handler)
    ) as client:
        with capture_logs() as captured:
            resp = await client.get("/guestFile")

    assert resp.status_code == 302
    warning = next(
        e for e in captured if e["event"] == "connector_redirect_not_followed_cross_origin"
    )
    assert warning["location"] == expected
    rendered = repr(captured)
    for mark in ("PATHMARK", "QUERYMARK", "FRAGMARK", "USERMARK", "PASSMARK"):
        assert mark not in rendered


@pytest.mark.parametrize(
    "location",
    [
        "/PATHMARK?q=QUERYMARK",
        "https://[::1/PATHMARK?q=QUERYMARK",
        "https://xn--a.example.com/PATHMARK?q=QUERYMARK",
        "https:PATHMARK?q=QUERYMARK",
        "https://other.example.com\\PATHMARK?q=QUERYMARK",
        "https://other.example.com%2FPATHMARK",
    ],
)
def test_location_without_host_logs_one_fixed_mark(location: str) -> None:
    from meho_backplane.connectors._shared.log_host import UNPARSEABLE_ADDRESS, host_for_log

    assert host_for_log(location) == UNPARSEABLE_ADDRESS


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        (
            "https://\u0939\u093f\u0902\u0926\u0940.\u092d\u093e\u0930\u0924/PATHMARK",
            "\u0939\u093f\u0902\u0926\u0940.\u092d\u093e\u0930\u0924",
        ),
        ("https://B\u00fccher.example/PATHMARK", "b\u00fccher.example"),
        ("https://[::1]:8443/PATHMARK", "::1"),
    ],
)
def test_valid_non_ascii_or_ipv6_host_is_logged(location: str, expected: str) -> None:
    """A valid host name with a combining mark, or an IPv6 address, is logged as is."""
    from meho_backplane.connectors._shared.log_host import host_for_log

    assert host_for_log(location) == expected
    assert host_for_log(httpx.URL(location)) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "location",
    [
        "https://[::1/PATHMARK?q=QUERYMARK",
        "https://xn--a.example.com/PATHMARK?q=QUERYMARK",
        "https:PATHMARK?q=QUERYMARK",
    ],
)
async def test_unreadable_redirect_address_logs_one_fixed_mark(location: str) -> None:
    """A Location httpx cannot read is logged as one fixed mark; the error has one fixed text."""
    from meho_backplane.connectors._shared.log_host import (
        UNPARSEABLE_ADDRESS,
        UNREADABLE_LOCATION_MESSAGE,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": location})

    async with httpx.AsyncClient(
        base_url="https://vc.example.com", transport=httpx.MockTransport(handler)
    ) as plain_client:
        with pytest.raises(Exception) as plain_error:
            await plain_client.get("/guestFile")

    async with _SameOriginRedirectClient(
        base_url="https://vc.example.com", transport=httpx.MockTransport(handler)
    ) as client:
        with capture_logs() as captured, pytest.raises(Exception) as error:
            await client.get("/guestFile")

    assert type(error.value) is type(plain_error.value)
    assert str(error.value) == UNREADABLE_LOCATION_MESSAGE
    assert error.value.__context__ is None
    warning = next(
        e for e in captured if e["event"] == "connector_redirect_not_followed_cross_origin"
    )
    assert warning["from_url"] == "vc.example.com"
    assert warning["location"] == UNPARSEABLE_ADDRESS
    assert warning["reason"] == "unreadable address"
    rendered = repr(captured)
    for mark in ("PATHMARK", "QUERYMARK"):
        assert mark not in rendered


@pytest.mark.asyncio
async def test_redirect_without_location_header_is_returned_without_warning() -> None:
    """A 3xx answer without a Location header comes back as is, with no redirect warning."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302)

    async with _SameOriginRedirectClient(
        base_url="https://vc.example.com", transport=httpx.MockTransport(handler)
    ) as client:
        with capture_logs() as captured:
            resp = await client.get("/guestFile")

    assert resp.status_code == 302
    assert not any(e["event"] == "connector_redirect_not_followed_cross_origin" for e in captured)


@pytest.mark.asyncio
async def test_followed_redirect_then_cross_origin_logs_host_only() -> None:
    """After a followed same-origin hop, the vendor path is not in the warning."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/PATHMARK1?q=QUERYMARK1"})
        return httpx.Response(302, headers={"Location": "https://other.example.com/PATHMARK2"})

    async with _SameOriginRedirectClient(
        base_url="https://vc.example.com", transport=httpx.MockTransport(handler)
    ) as client:
        with capture_logs() as captured:
            await client.get("/start")

    warning = next(
        e for e in captured if e["event"] == "connector_redirect_not_followed_cross_origin"
    )
    assert warning["from_url"] == "vc.example.com"
    assert warning["location"] == "other.example.com"
    rendered = repr(captured)
    for mark in ("PATHMARK1", "PATHMARK2", "QUERYMARK1"):
        assert mark not in rendered


@pytest.mark.asyncio
async def test_pooled_client_caps_same_origin_redirect_chain() -> None:
    """A same-origin redirect loop is bounded, not followed indefinitely.

    A misconfigured same-origin reverse proxy that bounces every request to
    a new same-origin path must not spin until the read timeout. The client
    follows at most ``_MAX_SAME_ORIGIN_REDIRECTS`` hops, then raises
    ``httpx.TooManyRedirects``.
    """
    hop = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        hop["n"] += 1
        return httpx.Response(301, headers={"Location": f"/loop/{hop['n']}"})

    transport = httpx.MockTransport(handler)
    async with _SameOriginRedirectClient(
        base_url="https://loop.example.com",
        transport=transport,
    ) as client:
        with pytest.raises(httpx.TooManyRedirects):
            await client.get("/loop/0")


def test_same_origin_normalises_default_ports() -> None:
    """``_same_origin`` treats implicit and explicit default ports as equal.

    An origin is the ``(scheme, host, port)`` triple. ``_base_url`` builds an
    implicit-port URL (``https://h``); a normalising proxy may name the
    default port explicitly (``https://h:443/``). Both are the same origin,
    so the comparison must collapse the default port — otherwise the benign
    canonicalisation this client preserves would be refused as cross-origin.
    A genuinely different port (a non-default ``:8443``) stays cross-origin.
    """
    base = httpx.URL("https://nsx.example.com/api/session")
    explicit_default = httpx.URL("https://nsx.example.com:443/api/session/")
    plain_http = httpx.URL("http://nsx.example.com/api/session/")
    non_default_port = httpx.URL("https://nsx.example.com:8443/api/session/")

    assert _same_origin(base, explicit_default) is True
    # A scheme change (https -> http) is a different origin even on the host.
    assert _same_origin(base, plain_http) is False
    # A non-default explicit port is a genuinely different origin.
    assert _same_origin(base, non_default_port) is False


# ---------------------------------------------------------------------------
# Explicit http scheme on HttpConnector targets (#2587)
# ---------------------------------------------------------------------------


def test_base_url_defaults_to_https_and_elides_443() -> None:
    """No ``extras.scheme`` → https, with the :443 default port elided."""
    conn = _ConcreteHttpConnector()
    target = _make_target(host="vc.example.com", port=443)
    assert conn._base_url(target) == "https://vc.example.com"


def test_base_url_honors_explicit_http_scheme_with_port() -> None:
    """``extras={'scheme':'http'}`` + port 15672 → ``http://host:15672``.

    The RabbitMQ Management API case: plain HTTP on a non-default port must
    be reachable when the operator opts in via ``extras.scheme``.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target(host="rabbit.example.com", port=15672, extras={"scheme": "http"})
    assert conn._base_url(target) == "http://rabbit.example.com:15672"


def test_base_url_http_elides_default_port_80() -> None:
    """An explicit http target on port 80 elides the default port."""
    conn = _ConcreteHttpConnector()
    target = _make_target(host="plain.example.com", port=80, extras={"scheme": "http"})
    assert conn._base_url(target) == "http://plain.example.com"


def test_base_url_explicit_https_is_identical_to_default() -> None:
    """``extras={'scheme':'https'}`` behaves exactly like the implicit default."""
    conn = _ConcreteHttpConnector()
    explicit = _make_target(host="vc.example.com", port=443, extras={"scheme": "https"})
    implicit = _make_target(host="vc.example.com", port=443)
    assert conn._base_url(explicit) == conn._base_url(implicit) == "https://vc.example.com"


def test_base_url_https_keeps_non_default_port() -> None:
    """A non-default https port is preserved (regression guard on elision)."""
    conn = _ConcreteHttpConnector()
    target = _make_target(host="vc.example.com", port=8443, extras={"scheme": "https"})
    assert conn._base_url(target) == "https://vc.example.com:8443"


@pytest.mark.parametrize("bad_scheme", ["ftp", "htp", "HTTP", "ws", "", "tcp"])
def test_base_url_rejects_invalid_scheme(bad_scheme: str) -> None:
    """An invalid ``extras.scheme`` is refused at use, not silently coerced."""
    conn = _ConcreteHttpConnector()
    target = _make_target(extras={"scheme": bad_scheme})
    with pytest.raises(ValueError, match=r"invalid.*extras\.scheme"):
        conn._base_url(target)


def test_effective_scheme_missing_extras_defaults_https() -> None:
    """A target whose ``extras`` is absent/non-dict falls back to https."""
    no_extras = types.SimpleNamespace(name="t")
    assert _effective_scheme(no_extras) == "https"
    non_dict = types.SimpleNamespace(name="t", extras=None)
    assert _effective_scheme(non_dict) == "https"


@pytest.mark.asyncio
async def test_http_scheme_target_dispatches_over_http() -> None:
    """End-to-end: an http-scheme target's request reaches the http origin.

    Proves the scheme flows through ``_base_url`` into the pooled client and
    onto the wire — a request against a plain-HTTP management endpoint on
    :15672 is dispatched over ``http://``, not forced to ``https``.
    """
    conn = _ConcreteHttpConnector()
    target = _make_target(host="rabbit.example.com", port=15672, extras={"scheme": "http"})

    client = await conn._http_client(target)
    assert str(client.base_url) == "http://rabbit.example.com:15672"

    async with respx.mock(base_url="http://rabbit.example.com:15672") as mock:
        route = mock.get("/api/overview").respond(200, json={"ok": True})
        result = await conn._get_json(target, "/api/overview", operator=_make_operator("tok"))

    assert result == {"ok": True}
    assert route.called
    assert route.calls[0].request.url.scheme == "http"
    await conn.aclose()


@pytest.mark.asyncio
async def test_http_target_follows_same_origin_redirect_over_http() -> None:
    """An http target's same-origin trailing-slash redirect is followed.

    The same-origin redirect comparison keys on the *effective* scheme: an
    http base URL follows a same-origin http canonicalisation, and a
    scheme-upgrade to https is treated as cross-origin and refused (so no
    credential is replayed across the http→https boundary).
    """
    seen: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.scheme, request.url.path))
        if request.url.path == "/api/whoami":
            return httpx.Response(301, headers={"Location": "/api/whoami/"})
        return httpx.Response(200, json={"user": "guest"})

    transport = httpx.MockTransport(handler)
    async with _SameOriginRedirectClient(
        base_url="http://rabbit.example.com:15672",
        transport=transport,
    ) as client:
        resp = await client.get("/api/whoami")

    assert resp.status_code == 200
    assert seen == [
        ("GET", "http", "/api/whoami"),
        ("GET", "http", "/api/whoami/"),
    ]


def test_same_origin_http_scheme_upgrade_is_cross_origin() -> None:
    """An http→https redirect on the same host is a different origin."""
    http_base = httpx.URL("http://rabbit.example.com:15672/api/whoami")
    https_same_host = httpx.URL("https://rabbit.example.com:15672/api/whoami/")
    http_same = httpx.URL("http://rabbit.example.com:15672/api/whoami/")
    assert _same_origin(http_base, https_same_host) is False
    assert _same_origin(http_base, http_same) is True


# ---------------------------------------------------------------------------
# Socket-boundary address pinning (F13)
#
# These drive the real transport against loopback servers (respx is not
# used — it short-circuits above ``connect_tcp``, which is exactly the seam
# under test). They prove the pin dials only a guard-validated address, that
# a resolver flip between the screen and the connect cannot reach a blocked
# address, and that the original hostname is preserved for Host + TLS
# SNI/CA verification.
# ---------------------------------------------------------------------------


class _PinRecordingHandler(BaseHTTPRequestHandler):
    # HTTP/1.1 keepalive so a pooled client can reuse one connection across
    # requests (the reuse test asserts a single accepted TCP connection).
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.server.received_hosts.append(self.headers.get("Host"))  # type: ignore[attr-defined]
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        return None


class _PinLoopbackServer:
    """A recording loopback HTTP(S) server on 127.0.0.1:0.

    Counts accepted TCP connections (to prove keepalive reuse) and records
    the ``Host`` header of every request. When *ssl_context* is given it
    serves HTTPS by wrapping the listening socket.
    """

    def __init__(self, ssl_context: ssl.SSLContext | None = None) -> None:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _PinRecordingHandler)
        self._httpd.received_hosts = []  # type: ignore[attr-defined]
        self.connections = 0
        base_get_request = self._httpd.get_request

        def _counting_get_request() -> Any:
            self.connections += 1
            return base_get_request()

        self._httpd.get_request = _counting_get_request  # type: ignore[method-assign]
        if ssl_context is not None:
            self._httpd.socket = ssl_context.wrap_socket(self._httpd.socket, server_side=True)
        self._thread = _threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def received_hosts(self) -> list[str]:
        return self._httpd.received_hosts  # type: ignore[attr-defined,no-any-return]

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _patch_target_resolver(monkeypatch: pytest.MonkeyPatch, *ips: str) -> None:
    """Point the target guard's DNS seam at a fixed answer (no real DNS)."""
    import ipaddress

    addrs = [ipaddress.ip_address(ip) for ip in ips]
    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", lambda host: addrs)


def _server_tls_context(hostname: str) -> tuple[ssl.SSLContext, str]:
    """Return a TLS server context presenting a fresh CA-signed leaf for *hostname*.

    Returns ``(server_ssl_context, ca_pem)`` — the CA PEM is what a target
    pins via ``tls_ca_pin`` so the connector verifies the chain and the
    hostname while the socket is pinned to loopback.
    """
    ca_key, ca_cert = _gen_ca()
    leaf_key, leaf_cert = _gen_leaf(ca_key, ca_cert, hostname)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with _tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as cf:
        cf.write(leaf_cert.public_bytes(serialization.Encoding.PEM))
        cf.write(_key_pem(leaf_key))
        chain_path = cf.name
    server_ctx.load_cert_chain(chain_path)
    return server_ctx, _pem(ca_cert)


@pytest.mark.asyncio
async def test_dispatch_uses_pinned_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pooled client is built on the address-pinning transport."""
    monkeypatch.setenv(TARGET_SSRF_ALLOWLIST_ENV, "127.0.0.0/8")
    _patch_target_resolver(monkeypatch, "127.0.0.1")
    conn = _ConcreteHttpConnector()
    client = await conn._http_client(_make_target(host="appliance.test"))
    assert isinstance(client._transport._pool._network_backend, _PinnedAsyncBackend)
    await conn.aclose()


@pytest.mark.asyncio
async def test_pin_blocks_resolver_flip_to_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Screen a public answer, then the resolver flips to loopback: no dial.

    The bounded resolver-change test (acceptance criterion 2). The
    ``_http_client`` pre-check sees the public answer and pools a client;
    the transport's ``connect_tcp`` re-screens, sees the loopback answer,
    and refuses — so the live loopback server receives nothing.
    """
    monkeypatch.delenv(TARGET_SSRF_ALLOWLIST_ENV, raising=False)  # guard fully on
    server = _PinLoopbackServer()
    try:
        import ipaddress

        calls = {"n": 0}

        def _flipping_resolver(host: str) -> list[Any]:
            calls["n"] += 1
            # 1st call: the pre-check screens a public answer (passes).
            # 2nd call: the connect-time pin screens the loopback answer.
            ip = "93.184.216.34" if calls["n"] == 1 else "127.0.0.1"
            return [ipaddress.ip_address(ip)]

        monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", _flipping_resolver)
        conn = _ConcreteHttpConnector()
        target = _make_target(host="rebind.test", port=server.port, extras={"scheme": "http"})
        with pytest.raises(SsrfBlockedError):
            await conn._get_json(target, "/api/items", operator=_make_operator("tok"))
        assert server.received_hosts == []  # the blocked socket never opened
        await conn.aclose()
    finally:
        server.stop()


@pytest.mark.asyncio
async def test_pin_dials_validated_address_and_preserves_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An allowlisted private target connects and keeps the original Host.

    Acceptance criteria 3 + 5: the pin dials the validated loopback
    address, and the ``Host:`` header still carries the hostname (only the
    TCP target is rewritten).
    """
    monkeypatch.setenv(TARGET_SSRF_ALLOWLIST_ENV, "127.0.0.0/8")
    _patch_target_resolver(monkeypatch, "127.0.0.1")
    server = _PinLoopbackServer()
    try:
        conn = _ConcreteHttpConnector()
        target = _make_target(host="appliance.test", port=server.port, extras={"scheme": "http"})
        result = await conn._get_json(target, "/api/items", operator=_make_operator("tok"))
        assert result == {"ok": True}
        assert server.received_hosts == [f"appliance.test:{server.port}"]
        await conn.aclose()
    finally:
        server.stop()


@pytest.mark.asyncio
async def test_pin_reuses_pooled_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two requests on one client reuse a single pinned connection (keepalive).

    Acceptance criterion 4 (connection reuse): pinning must not defeat the
    pool — the second request rides the warm connection, so the server sees
    one TCP connection for two requests.
    """
    monkeypatch.setenv(TARGET_SSRF_ALLOWLIST_ENV, "127.0.0.0/8")
    _patch_target_resolver(monkeypatch, "127.0.0.1")
    server = _PinLoopbackServer()
    try:
        conn = _ConcreteHttpConnector()
        target = _make_target(host="appliance.test", port=server.port, extras={"scheme": "http"})
        await conn._get_json(target, "/api/a", operator=_make_operator("tok"))
        await conn._get_json(target, "/api/b", operator=_make_operator("tok"))
        assert len(server.received_hosts) == 2
        assert server.connections == 1
        await conn.aclose()
    finally:
        server.stop()


@pytest.mark.asyncio
async def test_pin_preserves_tls_sni_and_ca_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Over real TLS: the pin dials loopback while SNI + CA-pin verify the name.

    Acceptance criterion 3 end-to-end. The target pins the server's CA and
    resolves (via the guard seam) to loopback; the handshake succeeds only
    because SNI + certificate verification still use the hostname the leaf's
    SAN was issued for, not the pinned IP.
    """
    monkeypatch.setenv(TARGET_SSRF_ALLOWLIST_ENV, "127.0.0.0/8")
    _patch_target_resolver(monkeypatch, "127.0.0.1")
    server_ctx, ca_pem = _server_tls_context("appliance.lab.internal")
    server = _PinLoopbackServer(ssl_context=server_ctx)
    try:
        conn = _ConcreteHttpConnector()
        target = _make_target(host="appliance.lab.internal", port=server.port, tls_ca_pin=ca_pem)
        result = await conn._get_json(target, "/api/items", operator=_make_operator("tok"))
        assert result == {"ok": True}
        assert server.received_hosts == [f"appliance.lab.internal:{server.port}"]
        await conn.aclose()
    finally:
        server.stop()


@pytest.mark.asyncio
async def test_pin_tls_hostname_mismatch_still_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The pin does not weaken hostname verification: a wrong-name cert fails.

    The server presents a leaf for ``other.lab.internal`` but the target
    dials ``appliance.lab.internal``; even though the CA is pinned and the
    socket reaches loopback, the handshake fails closed on the SAN
    mismatch — proving the pin left hostname verification intact.
    """
    monkeypatch.setenv(TARGET_SSRF_ALLOWLIST_ENV, "127.0.0.0/8")
    _patch_target_resolver(monkeypatch, "127.0.0.1")
    server_ctx, ca_pem = _server_tls_context("other.lab.internal")
    server = _PinLoopbackServer(ssl_context=server_ctx)
    try:
        conn = _ConcreteHttpConnector()
        target = _make_target(host="appliance.lab.internal", port=server.port, tls_ca_pin=ca_pem)
        with pytest.raises(httpx.ConnectError):
            await conn._get_json(target, "/api/items", operator=_make_operator("tok"))
        await conn.aclose()
    finally:
        server.stop()


# ---------------------------------------------------------------------------
# Header parameters of a call never replace the sign-in headers
# ---------------------------------------------------------------------------

#: A made-up secret a caller tries to send in place of MEHO's sign-in.
_FORGED_SECRET = "made-up-forged-secret-7f3a"


class _ApiKeyHttpConnector(_ConcreteHttpConnector):
    """Signs in with an ``X-API-Key`` header instead of ``Authorization``."""

    async def auth_headers(self, target: Any, operator: Operator) -> dict[str, str]:
        return {"X-API-Key": f"key-{operator.raw_jwt}"}


def _header_descriptor(method: str, header_names: list[str]) -> Any:
    """An imported descriptor whose header parameters have *header_names*."""
    return types.SimpleNamespace(
        op_id=f"{method}:/api/items",
        method=method,
        path="/api/items",
        parameter_schema={
            "type": "object",
            "properties": {
                name: {"type": "string", "x-meho-param-loc": "header"} for name in header_names
            },
        },
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "authorization",
        " AUTHORIZATION ",
        "Cookie",
        "Host",
        "Proxy-Authorization",
        "Upgrade",
        "TE",
        "keep-alive",
        "Proxy-Connection",
        "Trailer",
    ],
)
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_call_header_with_a_reserved_name_is_refused_before_any_request(
    name: str, method: str
) -> None:
    """A reserved header name, in any case, is refused and nothing is sent.

    The error names the header, never the value the caller gave.
    """
    from meho_backplane.operations._branches import dispatch_ingested

    conn = _ConcreteHttpConnector()
    async with respx.mock(base_url="https://vcenter.example.com", assert_all_called=False) as mock:
        route = mock.route(path="/api/items").respond(200, json={})
        with pytest.raises(ValueError, match="may not be set by a call") as exc_info:
            await dispatch_ingested(
                connector=conn,
                descriptor=_header_descriptor(method, [name]),
                operator=_make_operator("tok"),
                target=_make_target(),
                params={name: _FORGED_SECRET},
            )
    assert not route.called
    assert _FORGED_SECRET not in str(exc_info.value)
    await conn.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["X-API-Key", "x-api-key"])
async def test_call_header_that_names_a_connector_sign_in_header_is_refused(name: str) -> None:
    """A header the connector sets for sign-in cannot be replaced, in any case.

    Checked through the real imported-op path (GET and POST) and with
    :class:`CallHeaders` passed to each transport seam.
    """
    from meho_backplane.operations._branches import dispatch_ingested

    conn = _ApiKeyHttpConnector()
    errors = []
    async with respx.mock(base_url="https://vcenter.example.com", assert_all_called=False) as mock:
        route = mock.route(path="/api/items").respond(200, json={})
        for method in ("GET", "POST"):
            with pytest.raises(ValueError, match="may not be set by a call") as dispatch_error:
                await dispatch_ingested(
                    connector=conn,
                    descriptor=_header_descriptor(method, [name]),
                    operator=_make_operator("tok"),
                    target=_make_target(),
                    params={name: _FORGED_SECRET},
                )
            errors.append(dispatch_error)
        with pytest.raises(ValueError, match="may not be set by a call") as get_error:
            await conn._request_json(
                _make_target(),
                "GET",
                "/api/items",
                operator=_make_operator("tok"),
                extra_headers=CallHeaders({name: _FORGED_SECRET}),
            )
        with pytest.raises(ValueError, match="may not be set by a call") as post_error:
            await conn._post_json(
                _make_target(),
                "/api/items",
                operator=_make_operator("tok"),
                extra_headers=CallHeaders({name: _FORGED_SECRET}),
            )
    assert not route.called
    for error in (*errors, get_error, post_error):
        assert _FORGED_SECRET not in str(error.value)
        assert "key-tok" not in str(error.value)
    await conn.aclose()


@pytest.mark.asyncio
async def test_ordinary_call_header_goes_out_next_to_the_sign_in_header() -> None:
    """A header the connector does not set reaches the wire with the sign-in."""
    conn = _ConcreteHttpConnector()
    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/items").respond(200, json={"ok": True})
        result = await conn._request_json(
            _make_target(),
            "GET",
            "/api/items",
            operator=_make_operator("tok"),
            extra_headers={"X-Request-Id": "r-1"},
        )
    assert result == {"ok": True}
    sent = route.calls.last.request
    assert sent.headers["authorization"] == "Bearer tok"
    assert sent.headers["x-request-id"] == "r-1"
    await conn.aclose()


@pytest.mark.asyncio
async def test_empty_call_headers_send_only_the_sign_in_header() -> None:
    """``None`` and ``{}`` call headers both leave the sign-in headers as they are."""
    conn = _ConcreteHttpConnector()
    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/items").respond(200, json={})
        for extra in (None, {}):
            await conn._request_json(
                _make_target(),
                "GET",
                "/api/items",
                operator=_make_operator("tok"),
                extra_headers=extra,
            )
            assert route.calls.last.request.headers["authorization"] == "Bearer tok"
    await conn.aclose()


@pytest.mark.asyncio
async def test_caller_of_a_second_tenant_cannot_send_another_token_in_a_header() -> None:
    """Each tenant's call carries its own sign-in; a forged one is refused.

    A caller of tenant B who passes tenant A's token as an
    ``Authorization`` header parameter is refused, and the requests that
    do go out carry only the sign-in of the caller's own operator.
    """
    from meho_backplane.operations._branches import dispatch_ingested

    conn = _ConcreteHttpConnector()
    operator_a = _make_operator("token-a")
    operator_b = Operator(
        sub="operator-b",
        name=None,
        email=None,
        raw_jwt="token-b",
        tenant_id=UUID(int=2),
        tenant_role=TenantRole.OPERATOR,
    )
    target_b = _make_target(
        target_id="22222222-2222-2222-2222-222222222222",
        tenant_id="00000000-0000-0000-0000-000000000002",
    )
    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        route = mock.get("/api/items").respond(200, json={})
        with pytest.raises(ValueError, match="may not be set by a call"):
            await dispatch_ingested(
                connector=conn,
                descriptor=_header_descriptor("GET", ["Authorization"]),
                operator=operator_b,
                target=target_b,
                params={"Authorization": "Bearer token-a"},
            )
        assert not route.called
        descriptor = _header_descriptor("GET", ["X-Request-Id"])
        await dispatch_ingested(
            connector=conn,
            descriptor=descriptor,
            operator=operator_a,
            target=_make_target(),
            params={"X-Request-Id": "a"},
        )
        await dispatch_ingested(
            connector=conn,
            descriptor=descriptor,
            operator=operator_b,
            target=target_b,
            params={"X-Request-Id": "b"},
        )
    sent = [call.request.headers for call in route.calls]
    assert [(h["authorization"], h["x-request-id"]) for h in sent] == [
        ("Bearer token-a", "a"),
        ("Bearer token-b", "b"),
    ]
    await conn.aclose()


class _SessionHttpConnector(_ConcreteHttpConnector):
    """Signs in with a session header and asks for one media type by default."""

    async def auth_headers(self, target: Any, operator: Operator) -> dict[str, str]:
        return {"X-Session-Token": f"session-{operator.raw_jwt}", "Accept": "application/json"}


class _PassThroughPostConnector(_ApiKeyHttpConnector):
    """Overrides ``_post_json`` and passes ``extra_headers`` on unchanged, like NSX."""

    async def _post_json(self, target: Any, path: str, **kwargs: Any) -> dict[str, Any]:
        return await super()._post_json(target, path, **kwargs)


@pytest.mark.asyncio
async def test_connector_headers_replace_its_sign_in_headers_of_the_same_name() -> None:
    """A typed connector's own headers still replace an auth header (B-115).

    A connector refreshes its session token or asks for another media type
    by passing a plain dict; that is connector code, not caller input, so
    it goes out on GET and POST instead of being refused.
    """
    conn = _SessionHttpConnector()
    own = {"X-Session-Token": "session-renewed", "accept": "application/vnd.vendor+json"}
    async with respx.mock(base_url="https://vcenter.example.com") as mock:
        get_route = mock.get("/api/items").respond(200, json={"ok": True})
        post_route = mock.post("/api/items").respond(201, json={"id": 1})
        assert await conn._request_json(
            _make_target(), "GET", "/api/items", operator=_make_operator("tok"), extra_headers=own
        ) == {"ok": True}
        assert await conn._post_json(
            _make_target(), "/api/items", operator=_make_operator("tok"), extra_headers=own
        ) == {"id": 1}
    for route in (get_route, post_route):
        sent = route.calls.last.request.headers
        assert sent["x-session-token"] == "session-renewed"
        assert sent.get_list("accept") == ["application/vnd.vendor+json"]
    await conn.aclose()


@pytest.mark.asyncio
async def test_imported_op_cannot_replace_a_session_header_the_connector_allows_itself() -> None:
    """The same header names stay refused when the caller of an imported op sets them."""
    from meho_backplane.operations._branches import dispatch_ingested

    conn = _SessionHttpConnector()
    async with respx.mock(base_url="https://vcenter.example.com", assert_all_called=False) as mock:
        route = mock.route(path="/api/items").respond(200, json={})
        for method in ("GET", "POST"):
            for name in ("X-Session-Token", "accept"):
                with pytest.raises(ValueError, match="may not be set by a call") as error:
                    await dispatch_ingested(
                        connector=conn,
                        descriptor=_header_descriptor(method, [name]),
                        operator=_make_operator("tok"),
                        target=_make_target(),
                        params={name: _FORGED_SECRET},
                    )
                assert _FORGED_SECRET not in str(error.value)
    assert not route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_call_headers_stay_marked_through_a_connector_override() -> None:
    """An override that passes ``extra_headers`` on keeps the refusal."""
    from meho_backplane.operations._branches import dispatch_ingested

    conn = _PassThroughPostConnector()
    async with respx.mock(base_url="https://vcenter.example.com", assert_all_called=False) as mock:
        route = mock.post("/api/items").respond(200, json={})
        with pytest.raises(ValueError, match="may not be set by a call"):
            await dispatch_ingested(
                connector=conn,
                descriptor=_header_descriptor("POST", ["X-API-Key"]),
                operator=_make_operator("tok"),
                target=_make_target(),
                params={"X-API-Key": _FORGED_SECRET},
            )
    assert not route.called
    await conn.aclose()


@pytest.mark.asyncio
async def test_imported_op_header_params_are_marked_and_none_when_absent() -> None:
    """The resolver tags header params as call headers; no params gives ``None``."""
    from meho_backplane.operations._branches import resolve_ingested_request

    conn = _ConcreteHttpConnector()
    with_header = await resolve_ingested_request(
        connector=conn,
        descriptor=_header_descriptor("GET", ["X-Request-Id"]),
        operator=_make_operator("tok"),
        target=_make_target(),
        params={"X-Request-Id": "r-1"},
    )
    assert isinstance(with_header.headers, CallHeaders)
    assert with_header.headers == {"X-Request-Id": "r-1"}
    for params in ({}, {"other": "x"}):
        without = await resolve_ingested_request(
            connector=conn,
            descriptor=_header_descriptor("GET", ["X-Request-Id"]),
            operator=_make_operator("tok"),
            target=_make_target(),
            params=params,
        )
        assert without.headers is None
    await conn.aclose()
