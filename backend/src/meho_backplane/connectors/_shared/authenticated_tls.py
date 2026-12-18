# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one check a connector runs before it reads a credential: HTTPS with a checked certificate.

The connector kit offers :func:`require_authenticated_tls` as
``kit.require_authenticated_tls``. A connector calls it first, before it
reads the target's secret from Vault. It refuses a target that would send
the secret in plain text or to a server whose certificate MEHO does not
check:

* the target's ``extras.scheme`` is anything but ``https`` (plain ``http``
  included);
* ``verify_tls`` is not exactly ``True`` (``False``, ``None`` or a text
  such as ``"true"``);
* the host or the TLS server name (``tls_server_name``) is not a bare
  host name or IP address: empty, not text, or with a scheme, a port, a
  path, a user name, a query, a space or any other sign a host name does
  not have;
* the port is set but is not a whole number from 1 to 65535;
* the CA pin (``tls_ca_pin``) is not text or not a PEM certificate bundle.

Otherwise it returns an :class:`AuthenticatedTls`: an SSL context that
checks the certificate chain and the host name, and the name the
certificate must match. A CA pin adds the pinned CA to the system trust
store; it never turns a check off. ``tls_server_name`` changes the name the
certificate is checked against, so a target reached by IP address keeps
its host name check.

There is no switch to turn the check off. A connector that has to reach a
plain-HTTP API does not call this function. See
``docs-site/extend/connector-kit.md``, "HTTPS before the credential".
"""

from __future__ import annotations

import ipaddress
import re
import ssl
from collections.abc import Mapping
from dataclasses import dataclass

import httpx

from meho_backplane.connectors.adapters.http import _build_ca_pinned_ssl_context
from meho_backplane.own_message import ConnectorOwnMessage

__all__ = ["AuthenticatedTls", "InsecureTransportError", "require_authenticated_tls"]


class InsecureTransportError(ConnectorOwnMessage, ValueError):
    """The target would send its credential without HTTPS and a checked certificate.

    Raised by :func:`require_authenticated_tls` before any secret is read.
    The message is a fixed sentence of MEHO: it never holds the CA pin, the
    host or any other value of the target.
    """


@dataclass(frozen=True, slots=True)
class AuthenticatedTls:
    """What a connector uses to reach the target over checked HTTPS.

    Pass :attr:`ssl_context` as ``verify=`` to the client or transport, and
    :attr:`server_name` as the ``sni_hostname`` request extension of
    ``httpx`` when it differs from the host in the address.
    """

    #: Checks the chain (``CERT_REQUIRED``) and the host name.
    ssl_context: ssl.SSLContext
    #: The name the server certificate must match: ``tls_server_name`` when
    #: set, else the target's host.
    server_name: str


def _refuse(reason: str) -> InsecureTransportError:
    return InsecureTransportError(
        f"MEHO sends a credential only over HTTPS with a checked certificate: {reason}"
    )


# One DNS label: letters, digits, "-" and "_", no "-" at either end. A
# host name is one or more labels joined by dots, 253 signs at most. An
# allowlist, so no URL sign (":", "/", "@", "?", "#", "\\", space) gets in.
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOST_NAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")


def _is_bare_host(value: object) -> bool:
    """True for a host name or an IP address with nothing else around it."""
    if not isinstance(value, str) or not value.isascii():
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return len(value) <= 253 and _HOST_NAME.fullmatch(value) is not None
    # An IPv6 zone ("fe80::1%eth0") takes any sign after "%"; refuse it.
    return getattr(address, "scope_id", None) is None


def _checked_host(target: object) -> str:
    host = getattr(target, "host", None)
    if not isinstance(host, str) or not host.strip():
        raise _refuse("the target has no host")
    if not _is_bare_host(host):
        raise _refuse("the target's host must be a bare host name or IP address")
    return host


def _check_port(target: object) -> None:
    port = getattr(target, "port", None)
    if port is None:
        return
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise _refuse("the target's port is not a number from 1 to 65535")


def _check_scheme(target: object) -> None:
    extras = getattr(target, "extras", None)
    if extras is None:
        return
    if not isinstance(extras, Mapping):
        raise _refuse("the target's settings (extras) are not a mapping")
    if extras.get("scheme", "https") != "https":
        raise _refuse("the target is set to a scheme other than https")


def _ssl_context(target: object) -> ssl.SSLContext:
    ca_pin = getattr(target, "tls_ca_pin", None)
    if ca_pin is None or ca_pin == "":
        # The same trust store as an HttpConnector target without a pin:
        # SSL_CERT_FILE / SSL_CERT_DIR when set, else the certifi bundle.
        return httpx.create_ssl_context()
    if not isinstance(ca_pin, str):
        raise _refuse("the target's CA pin is not text")
    try:
        return _build_ca_pinned_ssl_context(ca_pin)
    except (ssl.SSLError, ValueError, TypeError):
        # TypeError: the pin holds a sign that is not ASCII.
        # No text of the pin or of the SSL error goes into the message.
        raise _refuse("the target's CA pin is not a PEM certificate bundle") from None


def require_authenticated_tls(target: object) -> AuthenticatedTls:
    """Check that *target* is reached over HTTPS with a checked certificate.

    Call it before reading the target's secret. It raises
    :class:`InsecureTransportError` when the target is set to plain HTTP,
    turns the certificate check off, or has a setting of the wrong type or
    shape. It reads no secret and opens no connection.
    """
    _check_scheme(target)
    host = _checked_host(target)
    _check_port(target)
    if getattr(target, "verify_tls", None) is not True:
        raise _refuse("the target turns the certificate check off (verify_tls is not true)")
    server_name = getattr(target, "tls_server_name", None)
    if server_name is not None and not _is_bare_host(server_name):
        raise _refuse("the target's TLS server name must be a bare host name or IP address")
    context = _ssl_context(target)
    # Both are on in every context built above; check anyway so a later
    # change to the builders cannot hand out a context that skips a check.
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise _refuse("the SSL context does not check the certificate")
    return AuthenticatedTls(ssl_context=context, server_name=server_name or host)
