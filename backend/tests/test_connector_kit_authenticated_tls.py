# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``kit.require_authenticated_tls``: HTTPS with a checked certificate before any secret is read.

These tests check that:

* a target set to plain HTTP, or with the certificate check off, is refused
  before the Vault read, in the way the kit docs tell a package to log in;
* every wrong type or shape of a TLS setting is refused, and the refusal
  holds no text of the CA pin;
* a private CA pin lets a real TLS handshake through, while the host name
  check stays on: on the pinned transport that dials an IP address for a
  host name, and on a target reached by IP address with a TLS server name;
* two tenants with a target of the same name each get only their own CA pin.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import httpx
import meho_connector_kit as kit
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from meho_backplane.connectors._shared import vault_creds
from meho_backplane.connectors._shared.pinned_transport import build_port_pinned_async_transport

_HOST = "target.example.test"
_MADE_UP_SECRET = "zq-made-up-secret-7731"


def _target(**overrides: Any) -> SimpleNamespace:
    fields: dict[str, Any] = {
        "tenant_id": "tenant-a",
        "id": "target-1",
        "name": "widget",
        "host": _HOST,
        "extras": {},
        "auth_model": "shared_service_account",
        "verify_tls": True,
        "secret_ref": "widget",
        "tls_ca_pin": None,
        "tls_server_name": None,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


# --- refusals before the Vault read -------------------------------------------


async def _documented_login(target: Any) -> dict[str, object]:
    """The order the kit docs give: the TLS check, then the Vault read."""
    kit.require_authenticated_tls(target)
    return await kit.load_vault_secret_data(target, cast(kit.Operator, SimpleNamespace()))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"extras": {"scheme": "http"}}, id="plain-http"),
        pytest.param({"verify_tls": False}, id="verify-tls-false"),
    ],
)
async def test_plain_http_and_verify_off_are_refused_before_the_vault_read(
    overrides: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    vault_read = AsyncMock(return_value=("ref", {"password": _MADE_UP_SECRET}))
    monkeypatch.setattr(vault_creds, "_resolve_and_load", vault_read)

    with pytest.raises(kit.InsecureTransportError):
        await _documented_login(_target(**overrides))

    vault_read.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_checked_https_target_goes_on_to_the_vault_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault_read = AsyncMock(return_value=("ref", {"password": "x"}))
    monkeypatch.setattr(vault_creds, "_resolve_and_load", vault_read)

    await _documented_login(_target())

    vault_read.assert_awaited_once()


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"extras": {"scheme": "HTTP"}}, id="scheme-upper-case-http"),
        pytest.param({"extras": {"scheme": "HTTPS"}}, id="scheme-upper-case-https"),
        pytest.param({"extras": {"scheme": "ftp"}}, id="scheme-other"),
        pytest.param({"extras": {"scheme": ""}}, id="scheme-empty"),
        pytest.param({"extras": {"scheme": None}}, id="scheme-null"),
        pytest.param({"extras": ["scheme", "https"]}, id="extras-not-a-mapping"),
        pytest.param({"verify_tls": None}, id="verify-tls-null"),
        pytest.param({"verify_tls": "true"}, id="verify-tls-text"),
        pytest.param({"verify_tls": 1}, id="verify-tls-number"),
        pytest.param({"verify_tls": False, "tls_ca_pin": "pin"}, id="verify-off-with-pin"),
        pytest.param({"host": ""}, id="host-empty"),
        pytest.param({"host": "   "}, id="host-blank"),
        pytest.param({"host": None}, id="host-null"),
        pytest.param({"host": 42}, id="host-number"),
        pytest.param({"host": f"http://{_HOST}"}, id="host-with-scheme"),
        pytest.param({"host": f"{_HOST}/api"}, id="host-with-path"),
        pytest.param({"host": f"user@{_HOST}"}, id="host-with-user"),
        pytest.param({"host": f" {_HOST}"}, id="host-with-space"),
        pytest.param({"host": f"evil.example.test?{_HOST}"}, id="host-with-query"),
        pytest.param({"host": "evil.example.test#x"}, id="host-with-fragment"),
        pytest.param({"host": "evil.example.test\\x"}, id="host-with-backslash"),
        pytest.param({"host": "evil.example.test foo"}, id="host-with-inner-space"),
        pytest.param({"host": f"{_HOST}\n"}, id="host-with-newline"),
        pytest.param({"host": f"{_HOST}\x00"}, id="host-with-control-sign"),
        pytest.param({"host": f"http:{_HOST}"}, id="host-with-scheme-no-slashes"),
        pytest.param({"host": f"{_HOST}:8443"}, id="host-with-port"),
        pytest.param({"host": f"{_HOST}:abc"}, id="host-with-text-port"),
        pytest.param({"host": f"{_HOST}:0"}, id="host-with-port-zero"),
        pytest.param({"host": "[::1]"}, id="host-ipv6-in-brackets"),
        pytest.param({"host": "fe80::1%eth0?x"}, id="host-ipv6-with-zone"),
        pytest.param({"host": "-bad.example.test"}, id="host-label-starts-with-dash"),
        pytest.param({"host": "a..example.test"}, id="host-empty-label"),
        pytest.param({"host": f"{'a' * 64}.example.test"}, id="host-label-too-long"),
        pytest.param({"host": "zielt\u00fcr.example.test"}, id="host-not-ascii"),
        pytest.param({"port": 0}, id="port-zero"),
        pytest.param({"port": 65536}, id="port-too-big"),
        pytest.param({"port": -1}, id="port-negative"),
        pytest.param({"port": True}, id="port-bool"),
        pytest.param({"port": "443"}, id="port-text"),
        pytest.param({"port": 443.0}, id="port-float"),
        pytest.param({"tls_server_name": ""}, id="server-name-empty"),
        pytest.param({"tls_server_name": 7}, id="server-name-number"),
        pytest.param({"tls_server_name": " "}, id="server-name-blank"),
        pytest.param({"tls_server_name": f"https://{_HOST}"}, id="server-name-with-scheme"),
        pytest.param({"tls_server_name": f"{_HOST}:443"}, id="server-name-with-port"),
        pytest.param({"tls_server_name": f"{_HOST}/x"}, id="server-name-with-path"),
        pytest.param({"tls_server_name": f"user@{_HOST}"}, id="server-name-with-user"),
        pytest.param({"tls_server_name": f"{_HOST}?x"}, id="server-name-with-query"),
        pytest.param({"tls_server_name": f"{_HOST}#x"}, id="server-name-with-fragment"),
        pytest.param({"tls_server_name": f"{_HOST}\\x"}, id="server-name-with-backslash"),
        pytest.param({"tls_server_name": f"a {_HOST}"}, id="server-name-with-space"),
        pytest.param({"tls_server_name": f"{_HOST}\t"}, id="server-name-with-tab"),
        pytest.param({"tls_ca_pin": 123}, id="ca-pin-number"),
        pytest.param({"tls_ca_pin": b"-----BEGIN CERTIFICATE-----"}, id="ca-pin-bytes"),
    ],
)
def test_a_wrong_tls_setting_is_refused(overrides: dict[str, Any]) -> None:
    with pytest.raises(kit.InsecureTransportError) as caught:
        kit.require_authenticated_tls(_target(**overrides))
    assert str(caught.value).startswith("MEHO sends a credential only over HTTPS")


@pytest.mark.parametrize(
    ("overrides", "server_name"),
    [
        pytest.param({"host": "10.0.0.5"}, "10.0.0.5", id="ipv4"),
        pytest.param({"host": "::1"}, "::1", id="ipv6"),
        pytest.param({"host": "vc_01.lab-a.example.test"}, "vc_01.lab-a.example.test", id="name"),
        pytest.param({"host": "localhost", "port": 8443}, "localhost", id="name-and-port"),
        pytest.param({"port": 1}, _HOST, id="port-lowest"),
        pytest.param({"port": 65535}, _HOST, id="port-highest"),
        pytest.param({"port": None}, _HOST, id="port-unset"),
    ],
)
def test_a_bare_host_and_a_good_port_pass(overrides: dict[str, Any], server_name: str) -> None:
    assert kit.require_authenticated_tls(_target(**overrides)).server_name == server_name


def test_a_target_without_settings_uses_https() -> None:
    tls = kit.require_authenticated_tls(_target(extras=None))
    assert tls.server_name == _HOST


def test_a_broken_ca_pin_is_refused_without_its_text() -> None:
    pin = f"-----BEGIN CERTIFICATE-----\n{_MADE_UP_SECRET}\n-----END CERTIFICATE-----\n"

    with pytest.raises(kit.InsecureTransportError) as caught:
        kit.require_authenticated_tls(_target(tls_ca_pin=pin))

    assert _MADE_UP_SECRET not in str(caught.value)
    assert _MADE_UP_SECRET not in repr(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


def test_a_ca_pin_with_a_sign_that_is_not_ascii_is_refused_without_its_text() -> None:
    pin = f"-----BEGIN CERTIFICATE-----\n{_MADE_UP_SECRET}\u00e9\n-----END CERTIFICATE-----\n"

    with pytest.raises(kit.InsecureTransportError) as caught:
        kit.require_authenticated_tls(_target(tls_ca_pin=pin))

    assert _MADE_UP_SECRET not in str(caught.value)
    assert _MADE_UP_SECRET not in repr(caught.value)
    assert caught.value.__cause__ is None


def test_the_refusal_is_an_own_message_of_meho() -> None:
    assert issubclass(kit.InsecureTransportError, kit.ConnectorOwnMessage)
    assert issubclass(kit.InsecureTransportError, ValueError)


def test_the_default_context_checks_the_chain_and_the_host_name() -> None:
    tls = kit.require_authenticated_tls(_target())

    assert tls.ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert tls.ssl_context.check_hostname
    assert tls.server_name == _HOST


def test_an_explicit_https_scheme_and_an_empty_pin_are_the_default() -> None:
    tls = kit.require_authenticated_tls(_target(extras={"scheme": "https"}, tls_ca_pin=""))
    assert tls.ssl_context.check_hostname


# --- real handshakes with a private CA ----------------------------------------


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _make_ca(name: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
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
    ca: tuple[ec.EllipticCurvePrivateKey, x509.Certificate], name: str
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = _key()
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca[1].subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca[0].public_key()),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(ca[0], hashes.SHA256())
    )
    return key, cert


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


@asynccontextmanager
async def _tls_server(
    leaf: tuple[ec.EllipticCurvePrivateKey, x509.Certificate], tmp_path: Path
) -> AsyncIterator[int]:
    """A local HTTPS server on 127.0.0.1 that answers ``ok``; yields its port."""
    chain = tmp_path / "server.pem"
    chain.write_text(
        _pem(leaf[1])
        + leaf[0]
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode("ascii")
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(chain)

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            # The client refused our certificate and hung up: that is the
            # case the failing-handshake tests want, so nothing to answer.
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0, ssl=server_ctx)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        await server.wait_closed()


async def _get_over_pinned_transport(tls: kit.AuthenticatedTls, port: int) -> httpx.Response:
    """GET ``https://target.example.test`` while the socket dials 127.0.0.1."""
    transport = build_port_pinned_async_transport(
        lambda _host, _port: ["127.0.0.1"],
        verify=tls.ssl_context,
        own_origin=(_HOST, port),
    )
    async with kit.build_http_client(transport=transport) as client:
        return await client.get(f"https://{_HOST}:{port}/")


def _verify_error(exc: BaseException | None) -> ssl.SSLCertVerificationError | None:
    """The certificate check error somewhere in the chain of *exc*."""
    while exc is not None:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return exc
        exc = exc.__cause__ or exc.__context__
    return None


def _is_name_mismatch(exc: BaseException) -> bool:
    error = _verify_error(exc)
    return error is not None and error.verify_code == 62


@pytest.mark.asyncio
async def test_a_private_ca_pin_passes_on_a_pinned_ip_address(tmp_path: Path) -> None:
    ca = _make_ca("meho-test-private-ca")
    tls = kit.require_authenticated_tls(_target(tls_ca_pin=_pem(ca[1])))

    async with _tls_server(_make_leaf(ca, _HOST), tmp_path) as port:
        response = await _get_over_pinned_transport(tls, port)

    assert response.status_code == 200
    assert response.text == "ok"


@pytest.mark.asyncio
async def test_the_pinned_ip_address_keeps_the_host_name_check(tmp_path: Path) -> None:
    ca = _make_ca("meho-test-private-ca")
    tls = kit.require_authenticated_tls(_target(tls_ca_pin=_pem(ca[1])))

    async with _tls_server(_make_leaf(ca, "other.example.test"), tmp_path) as port:
        with pytest.raises(httpx.ConnectError) as caught:
            await _get_over_pinned_transport(tls, port)

    assert _is_name_mismatch(caught.value)


@pytest.mark.asyncio
async def test_without_the_pin_the_private_ca_is_not_trusted(tmp_path: Path) -> None:
    ca = _make_ca("meho-test-private-ca")
    tls = kit.require_authenticated_tls(_target())

    async with _tls_server(_make_leaf(ca, _HOST), tmp_path) as port:
        with pytest.raises(httpx.ConnectError) as caught:
            await _get_over_pinned_transport(tls, port)

    error = _verify_error(caught.value)
    assert error is not None
    assert error.verify_code != 62


@pytest.mark.asyncio
@pytest.mark.parametrize(("cert_name", "passes"), [(_HOST, True), ("other.example.test", False)])
async def test_a_target_reached_by_ip_checks_its_tls_server_name(
    cert_name: str, passes: bool, tmp_path: Path
) -> None:
    ca = _make_ca("meho-test-private-ca")
    tls = kit.require_authenticated_tls(
        _target(host="127.0.0.1", tls_server_name=_HOST, tls_ca_pin=_pem(ca[1]))
    )
    assert tls.server_name == _HOST

    async with (
        _tls_server(_make_leaf(ca, cert_name), tmp_path) as port,
        kit.build_http_client(verify=tls.ssl_context) as client,
    ):
        send = client.get(
            f"https://127.0.0.1:{port}/", extensions={"sni_hostname": tls.server_name}
        )
        if passes:
            assert (await send).status_code == 200
        else:
            with pytest.raises(httpx.ConnectError) as caught:
                await send
            assert _is_name_mismatch(caught.value)


@pytest.mark.asyncio
async def test_two_tenants_with_the_same_target_name_each_get_only_their_own_pin(
    tmp_path: Path,
) -> None:
    ca_a = _make_ca("meho-test-ca-tenant-a")
    ca_b = _make_ca("meho-test-ca-tenant-b")
    tls_a = kit.require_authenticated_tls(_target(tenant_id="tenant-a", tls_ca_pin=_pem(ca_a[1])))
    tls_b = kit.require_authenticated_tls(_target(tenant_id="tenant-b", tls_ca_pin=_pem(ca_b[1])))
    assert tls_a.ssl_context is not tls_b.ssl_context

    async with _tls_server(_make_leaf(ca_a, _HOST), tmp_path) as port:
        assert (await _get_over_pinned_transport(tls_a, port)).status_code == 200
        with pytest.raises(httpx.ConnectError) as caught:
            await _get_over_pinned_transport(tls_b, port)
    assert _verify_error(caught.value) is not None

    # Tenant B's plain-HTTP target is refused; tenant A's target is untouched.
    with pytest.raises(kit.InsecureTransportError):
        kit.require_authenticated_tls(_target(tenant_id="tenant-b", extras={"scheme": "http"}))
    assert kit.require_authenticated_tls(_target(tenant_id="tenant-a")).server_name == _HOST
