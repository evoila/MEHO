# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Does a Keycloak address serve the same login keys as MEHO's own login?

Login keys are the public keys a Keycloak uses to sign its logins. The
same login keys mean the same login system, also under a second name or an
IP that :func:`~meho_backplane.targets.high_risk.meho_own_reason` does not
match. :func:`same_login_keys` answers:

* ``same_login_keys`` -- one of MEHO's signing keys is in the target's list
  (the same public parts, whatever the key id; they are compared as
  numbers, so another encoding of the same key is the same key);
* ``other_login_keys`` -- MEHO proved other keys, with every entry of both
  lists read. At least one path must serve a key list: a 404 proves no
  other keys, also Keycloak's own answer that the realm does not exist;
* ``not_checked`` -- anything else. The check fails closed.

MEHO reads its own key list fresh from its own login address (no cache),
and the list of the realm with the same name from the target, at the root
and at ``/auth`` (where MEHO's chart serves Keycloak), with the target's
TLS settings. The realm is the one in the issuer address, else the one the
discovery document names, else the one in ``keycloak_admin_url``. An admin
address that is set must have the one shape
``http(s)://host[:port][/base]/admin/realms/<realm>``; with any other, the
answer is ``not_checked`` and no request is sent.

Every entry of a list is read first. MEHO's own code reads the public parts
of the key from the entry: the modulus and the exponent of an RSA key, the
curve and the public value of an EC or OKP key. An entry counts as read only
when it is well formed: it holds no private field, its public parts form a
real key, and a signature algorithm in ``alg`` fits the key type and curve.
On MEHO's own side, a key that cannot sign a login (by its key type and
curve, or because its ``use``, ``key_ops`` or ``alg`` says so) is left out.
On the target, every read entry counts, whatever its ``use``, ``key_ops``
or ``alg`` says: an entry with the key of one of MEHO's signing keys gives
``same_login_keys``, also under another key id. An entry of the target that is not
well formed gives ``not_checked``, also when it holds one of MEHO's own keys.

Both lists are public, so no credential is sent: the read of the target
follows no redirect and keeps no cookie. The function opens no database
session, writes nothing and keeps no state.
"""

from __future__ import annotations

import asyncio
import base64
import http.cookiejar
import ipaddress
import json
import re
from typing import TYPE_CHECKING, Any, Final, Literal
from urllib.parse import unquote, urlsplit

import structlog

from meho_backplane.auth.principal_block import PrincipalBlockedStepError
from meho_backplane.input_refusal import FixedMessageError
from meho_backplane.targets.high_risk import read_settings
from meho_backplane.targets.keycloak_realm_warnings import realm_from_url

if TYPE_CHECKING:
    from meho_backplane.settings import Settings

__all__ = ["LoginKeysAnswer", "login_address", "same_login_keys"]

_log = structlog.get_logger(__name__)

LoginKeysAnswer = Literal["same_login_keys", "other_login_keys", "not_checked"]
_PathVerdict = Literal["same", "other", "absent", "unknown"]
#: The public parts of a key: the key type, then the modulus and the exponent
#: (RSA), or the curve and the public value (EC, OKP).
_PublicParts = tuple[str | int | bytes, ...]
#: The readable keys of a list (their public parts), and whether every entry
#: was readable.
_KeySet = tuple[set[_PublicParts], bool]

#: The paths a realm's key list is read from: the root, and ``/auth``, where
#: MEHO's chart serves Keycloak (``KC_HTTP_RELATIVE_PATH``).
_KEY_LIST_PATHS: Final = ("", "/auth")

#: The fields that hold the public numbers of a key, per key type.
_PUBLIC_VALUES: Final[dict[str, tuple[str, ...]]] = {
    "RSA": ("n", "e"),
    "EC": ("x", "y"),
    "OKP": ("x",),
}

#: The private fields of a key entry (RFC 7518 section 6). A public key list
#: holds none of them.
_PRIVATE_FIELDS: Final = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})

#: The byte length of the public value of an ``OKP`` key, per curve (RFC 8037).
_OKP_SIZES: Final = {"Ed25519": 32, "Ed448": 57, "X25519": 32, "X448": 56}

#: The Edwards curves of the signing ``OKP`` keys, as (p, a, d) of the curve
#: ``a*x^2 + y^2 = 1 + d*x^2*y^2`` over the numbers modulo the prime p
#: (RFC 8032 sections 5.1 and 5.2). The ``cryptography`` package loads any
#: 32 or 57 bytes as a public key of these curves, so MEHO's own code checks
#: that the bytes decode to a point.
_ED25519_P: Final = 2**255 - 19
_ED448_P: Final = 2**448 - 2**224 - 1
_EDWARDS_CURVES: Final[dict[str, tuple[int, int, int]]] = {
    "Ed25519": (_ED25519_P, -1, -121665 * pow(121666, -1, _ED25519_P) % _ED25519_P),
    "Ed448": (_ED448_P, 1, -39081 % _ED448_P),
}

#: The smallest RSA modulus MEHO reads, in bits. A modulus that is even or
#: shorter is not a usable RSA key; the answer is ``not_checked``.
_RSA_MIN_BITS: Final = 1024

_BASE64URL: Final = re.compile(r"[A-Za-z0-9_-]+")

#: The one shape of an admin address:
#: ``http(s)://host[:port][/base]/admin/realms/<realm>``. The host is a name,
#: an IPv4 address or an IPv6 address in brackets.
_ADMIN_ADDRESS: Final = re.compile(
    r"(?i:https?)://"
    r"(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)"
    r"(?::(?P<port>[0-9]{1,5}))?"
    r"(?:/(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+)*"
    r"/admin/realms/(?P<realm>(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+)/?"
)

#: One part of a host name: 1 to 63 letters, digits and ``-``, with no ``-`` at
#: the start or the end.
_HOST_PART: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

#: The fields of an entry that are strings when present (RFC 7517 section 4,
#: RFC 7518 section 6.2.1.1).
_STRING_FIELDS: Final = ("kty", "use", "alg", "kid", "crv")

#: The key types that can sign, and the curves of an ``OKP`` key that can sign
#: (RFC 8037: ``X25519`` and ``X448`` are for key agreement only).
_SIGNING_KEY_TYPES: Final = frozenset({"RSA", "EC"})
_SIGNING_OKP_CURVES: Final = frozenset({"Ed25519", "Ed448"})

#: The ``use`` of a key that can sign a login.
_SIGNING_USE: Final = "sig"

#: The ``key_ops`` that let a public key check a login's signature.
_SIGNING_OPS: Final = frozenset({"sign", "verify"})

#: The signature algorithms of a key with a public half, each with the key type
#: and the curves it needs (RFC 7518, RFC 8037, RFC 8812).
_SIGNING_ALGS: Final[dict[str, tuple[str, frozenset[str] | None]]] = {
    **{f"{family}{bits}": ("RSA", None) for family in ("RS", "PS") for bits in (256, 384, 512)},
    "ES256": ("EC", frozenset({"P-256"})),
    "ES384": ("EC", frozenset({"P-384"})),
    "ES512": ("EC", frozenset({"P-521"})),
    "ES256K": ("EC", frozenset({"secp256k1"})),
    "EdDSA": ("OKP", _SIGNING_OKP_CURVES),
    "Ed25519": ("OKP", frozenset({"Ed25519"})),
    "Ed448": ("OKP", frozenset({"Ed448"})),
}

#: The last path parts of a standard Keycloak key list address, after
#: ``realms/<realm>``.
_KEY_LIST_TAIL: Final = ("protocol", "openid-connect", "certs")

_NOT_FOUND: Final = 404
_OK: Final = 200
_KEYCLOAK_PRODUCT: Final = "keycloak"

#: The time limit for reading one path of the target, in seconds.
_PATH_READ_LIMIT_SECONDS: Final = 5.0


def _is_refusal(exc: BaseException) -> bool:
    """A refusal of the block list, or of the address check of the target.

    The address check's connect error carries the address rule's own error
    in ``refusal``.
    """
    return isinstance(exc, PrincipalBlockedStepError) or isinstance(
        getattr(exc, "refusal", None), FixedMessageError
    )


def _is_keycloak(target: Any) -> bool:
    product = getattr(target, "product", None)
    return isinstance(product, str) and product.strip().lower() == _KEYCLOAK_PRODUCT


def _well_formed(key: dict[Any, Any]) -> bool:
    """Whether the entry is one of a public key list, with the right JSON types.

    It holds no private field, and every field the check uses has the JSON
    type the standard gives it.
    """
    kid, kty = key.get("kid"), key.get("kty")
    if not isinstance(kid, str) or not kid or not isinstance(kty, str):
        return False
    if _PRIVATE_FIELDS.intersection(key):
        return False
    if any(name in key and not isinstance(key[name], str) for name in _STRING_FIELDS):
        return False
    ops = key.get("key_ops", [])
    if not isinstance(ops, list) or not all(isinstance(op, str) for op in ops):
        return False
    return _alg_fits(key)


def _alg_fits(key: dict[str, Any]) -> bool:
    """Whether a signature algorithm in ``alg`` fits the key type and curve.

    An ``alg`` that is not a signature algorithm fits any key.
    """
    needs = _SIGNING_ALGS.get(key.get("alg", ""))
    if needs is None:
        return True
    kty, curves = needs
    return key["kty"] == kty and (curves is None or key.get("crv") in curves)


def _can_sign(key: dict[str, Any]) -> bool:
    """Whether the key can sign a login: its type and curve can, and nothing limits it.

    Only for a well-formed entry (:func:`_well_formed`).
    """
    kty = key["kty"]
    if kty not in _SIGNING_KEY_TYPES and not (
        kty == "OKP" and key.get("crv") in _SIGNING_OKP_CURVES
    ):
        return False
    ops = key.get("key_ops")
    return (
        key.get("use") in (None, _SIGNING_USE)
        and (ops is None or bool(_SIGNING_OPS.intersection(ops)))
        and (key.get("alg") is None or key["alg"] in _SIGNING_ALGS)
    )


def _octets(value: object) -> bytes | None:
    """The bytes of one base64url field; ``None`` when it is missing or not well formed."""
    if not isinstance(value, str) or not _BASE64URL.fullmatch(value):
        return None
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        return None


def _public_parts(key: dict[Any, Any]) -> _PublicParts | None:
    """The public parts of a well-formed entry, read from its public fields only.

    The numbers of an RSA or EC key are compared as numbers, so one more
    leading zero byte is the same key. ``None`` when a part is missing, is not
    well formed, or the parts form no real key (for example a point that is
    not on the curve).
    """
    kty, curve = key["kty"], key.get("crv")
    values = [_octets(key.get(name)) for name in _PUBLIC_VALUES.get(kty, ())]
    octets = [value for value in values if value is not None]
    if not octets or len(octets) != len(values):
        return None
    numbers = [int.from_bytes(value, "big") for value in octets]
    if kty == "RSA":
        return ("RSA", *numbers) if _real_key(numbers, None) else None
    if not isinstance(curve, str):
        return None
    if kty == "EC":
        return ("EC", curve, *numbers) if _real_key(numbers, curve) else None
    if len(octets[0]) == _OKP_SIZES.get(curve) and _edwards_point(octets[0], curve):
        return "OKP", curve, octets[0]
    return None


def _edwards_point(raw: bytes, curve: str) -> bool:
    """Whether *raw* decodes to a point of the Edwards curve *curve* (RFC 8032 5.1.3, 5.2.3).

    The top bit is the sign of x; the rest is y, which must be below p. A
    point with this y exists when ``x^2 = (1 - y^2) / (a - d*y^2)`` has a
    root. A curve that is not an Edwards curve (X25519, X448) takes any
    bytes of its length.
    """
    if curve not in _EDWARDS_CURVES:
        return True
    p, a, d = _EDWARDS_CURVES[curve]
    number = int.from_bytes(raw, "little")
    sign_bit = 8 * len(raw) - 1
    y, x_sign = number & ~(1 << sign_bit), number >> sign_bit
    if y >= p:
        return False
    x_square = (1 - y * y) * pow(a - d * y * y, -1, p) % p
    if x_square == 0:
        return x_sign == 0
    return pow(x_square, (p - 1) // 2, p) == 1


def _real_key(numbers: list[int], curve: str | None) -> bool:
    """Whether the numbers MEHO read form a real public key: RSA, or EC on *curve*.

    The ``cryptography`` package gets only these public numbers, so it checks
    them and picks no field; it refuses an RSA exponent that is even or below
    3. An RSA modulus must also be odd and have at least
    :data:`_RSA_MIN_BITS` bits, which the package does not check.
    """
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    curves = {
        "P-256": ec.SECP256R1(),
        "P-384": ec.SECP384R1(),
        "P-521": ec.SECP521R1(),
        "secp256k1": ec.SECP256K1(),
    }
    try:
        if curve is None:
            modulus, exponent = numbers
            if modulus % 2 == 0 or modulus.bit_length() < _RSA_MIN_BITS:
                return False
            rsa.RSAPublicNumbers(exponent, modulus).public_key()
        else:
            x, y = numbers
            ec.EllipticCurvePublicNumbers(x, y, curves[curve]).public_key()
    except Exception:  # an unknown curve, or numbers that form no real key
        return False
    return True


def _read_key(key: object) -> _PublicParts | None:
    """The public parts of one entry; ``None`` when the entry is not well formed."""
    if not isinstance(key, dict) or not _well_formed(key):
        return None
    return _public_parts(key)


def _key_set(jwks: object, *, signing_only: bool) -> _KeySet | None:
    """The readable keys of a public key list, and whether every entry was readable.

    Every entry is read first: an entry that is not well formed, holds a
    private field, or holds no real public key makes the list incomplete,
    whatever its ``use`` says. A key is its public parts only: the key id is a
    name, and the same key under another name is the same key. With
    *signing_only*, a key that cannot sign a login is left out. ``None``
    unless the list has at least one entry.
    """
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        return None
    found: set[_PublicParts] = set()
    complete = True
    for key in keys:
        public = _read_key(key)
        if public is None:
            complete = False
        elif isinstance(key, dict) and (not signing_only or _can_sign(key)):
            found.add(public)
    return found, complete


def _key_list_realm(url: str) -> str | None:
    """The realm of a standard Keycloak key list address.

    It is the path part right before ``/protocol/openid-connect/certs``, after
    a part ``realms``. So a base path with a part ``realms``, and a realm with
    the name ``realms``, are read right. ``None`` for any other address.
    """
    segments = [unquote(part) for part in urlsplit(url).path.split("/") if part]
    if len(segments) < 5 or tuple(segments[-3:]) != _KEY_LIST_TAIL or segments[-5] != "realms":
        return None
    return segments[-4]


def _admin_realm(url: str) -> str | None:
    """The realm of an admin address of the one shape; ``None`` for any other address.

    The shape is ``http(s)://host[:port][/base]/admin/realms/<realm>``, with no
    user name, query or fragment. A host name is checked part by part
    (:data:`_HOST_PART`); one final dot is taken off. The port is a number
    from 1 to 65535, and the realm name holds no control sign and no ``/``.
    """
    match = _ADMIN_ADDRESS.fullmatch(url)
    if match is None:
        return None
    host, port = match["host"], match["port"]
    if not host.startswith("[") and not all(
        _HOST_PART.fullmatch(part) for part in host.removesuffix(".").split(".")
    ):
        return None
    if port is not None and not 0 < int(port) < 2**16:
        return None
    try:
        if host.startswith("["):
            ipaddress.IPv6Address(host[1:-1])
        realm = unquote(match["realm"], errors="strict")
    except ValueError:  # no IPv6 address, or encoded bytes that are no text
        return None
    return realm if realm.isprintable() and "/" not in realm else None


async def _own_login_keys(settings: Settings) -> tuple[str | None, _KeySet | None]:
    """The keys of MEHO's own login realm, read fresh from MEHO's own login address.

    Also the realm the discovery document names: the one of the key list
    address, else the one of the issuer it names.
    """
    from meho_backplane.auth.jwt import _http_get_json

    discovery = await _http_get_json(
        f"{settings.keycloak_discovery_base}/.well-known/openid-configuration"
    )
    jwks_uri, issuer = discovery.get("jwks_uri"), discovery.get("issuer")
    if not isinstance(jwks_uri, str) or not jwks_uri:
        return None, None
    realm = _key_list_realm(jwks_uri)
    if realm is None and isinstance(issuer, str):
        realm = realm_from_url(issuer)
    return realm, _key_set(await _http_get_json(jwks_uri), signing_only=True)


class _BracketedHost:
    """*target* with its bare IPv6 address written in the URL form ``[address]``."""

    def __init__(self, target: Any, host: str) -> None:
        self._target = target
        self.host = host

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target, name)


def _url_ready(target: Any) -> Any:
    """*target*, with a bare IPv6 host in brackets so it fits into a URL."""
    host = getattr(target, "host", None)
    try:
        address = ipaddress.ip_address(host) if isinstance(host, str) else None
    except ValueError:
        return target
    if isinstance(address, ipaddress.IPv6Address):
        return _BracketedHost(target, f"[{host}]")
    return target


def login_address(target: Any) -> str | None:
    """The address the check reads for *target*: base address and TLS server name.

    ``None`` when MEHO cannot build it, and for a target of another product.
    """
    from meho_backplane.connectors.keycloak.connector import KeycloakConnector

    extras = getattr(target, "extras", None)
    scheme = extras.get("scheme", "https") if isinstance(extras, dict) else "https"
    if not _is_keycloak(target) or scheme not in ("http", "https"):
        return None
    try:
        base = KeycloakConnector()._base_url(_url_ready(target))
    except (KeyError, ValueError, TypeError):
        return None
    return f"{base} {getattr(target, 'tls_server_name', None) or ''}".strip()


async def _target_key_list(target: Any, realm: str, path: str) -> tuple[int, object]:
    """Read the public key list of *realm* from *target*: the status and the body.

    Uses the Keycloak connector's client, so the target's address check and
    TLS settings (``verify_tls``, ``tls_ca_pin``, ``tls_server_name``) hold.
    Sends no credential: the read follows no redirect (a redirect answer
    comes back as it is), and the client keeps no cookie.
    """
    from meho_backplane.connectors.adapters.http import (
        _read_capped_json_response,
        follow_no_redirect,
    )
    from meho_backplane.connectors.keycloak._paths import quote_segment
    from meho_backplane.connectors.keycloak.connector import KeycloakConnector

    connector = KeycloakConnector()
    target = _url_ready(target)
    client = await connector._ephemeral_http_client(target)
    # No domain is allowed, so the client takes no cookie and sends none.
    client.cookies.jar.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=()))
    async with client:
        with follow_no_redirect():
            response = await _read_capped_json_response(
                client,
                "GET",
                f"{path}/realms/{quote_segment(realm)}/protocol/openid-connect/certs",
                extensions=connector._request_extensions(target),
            )
    try:
        return response.status_code, json.loads(response.content)
    except ValueError:
        return response.status_code, None


async def _path_verdict(target: Any, realm: str, path: str, own: _KeySet) -> _PathVerdict:
    """The verdict of one path. A block refusal is raised; every other error is ``unknown``."""
    try:
        async with asyncio.timeout(_PATH_READ_LIMIT_SECONDS):
            status, body = await _target_key_list(target, realm, path)
    except Exception as exc:  # a failed read proves nothing
        if _is_refusal(exc):
            raise
        _log.info("login_keys_path_unknown", path=path or "/", error=type(exc).__name__)
        return "unknown"
    if status == _NOT_FOUND:
        return "absent"
    found = _key_set(body, signing_only=False) if status == _OK else None
    if found is None:
        return "unknown"
    if own[0] & found[0]:
        return "same"
    return "other" if found[1] else "unknown"


def _combined(verdicts: list[_PathVerdict], own_complete: bool) -> LoginKeysAnswer:
    """Any ``same`` wins.

    ``other`` needs MEHO's whole own list, every path to be ``other`` or
    ``absent`` (a 404), and at least one path to be ``other``.
    """
    if "same" in verdicts:
        return "same_login_keys"
    if (
        own_complete
        and "other" in verdicts
        and all(verdict in ("other", "absent") for verdict in verdicts)
    ):
        return "other_login_keys"
    return "not_checked"


async def _meho_side() -> tuple[str, _KeySet] | None:
    """MEHO's own login realm and its key list, read fresh; ``None`` when MEHO has none.

    The realm is the one in the issuer address, else the one the discovery
    document names, else the one in ``keycloak_admin_url``. An admin address
    that is set and does not have the one shape (:func:`_admin_realm`) gives
    ``None`` before any request is sent. A block refusal is raised.
    """
    settings = read_settings()
    if settings is None:
        return None
    admin_address = settings.keycloak_admin_url
    admin_realm = _admin_realm(admin_address) if admin_address else None
    if admin_address and admin_realm is None:
        _log.info("login_keys_not_checked", error="admin address not readable")
        return None
    try:
        discovered, own = await _own_login_keys(settings)
        realm = realm_from_url(str(settings.keycloak_issuer_url)) or discovered or admin_realm
    except Exception as exc:  # an unread own list proves nothing
        if _is_refusal(exc):
            raise
        _log.info("login_keys_not_checked", error=type(exc).__name__)
        return None
    if realm is None or not own or not own[0]:
        return None
    return realm, own


async def same_login_keys(target: Any) -> LoginKeysAnswer:
    """Whether *target* serves a login key of MEHO's own login realm.

    Reads the target's two paths at the same time, each with its own time
    limit, so one match counts also when the other path fails. A block
    refusal is raised to the caller.
    """
    if login_address(target) is None:
        return "not_checked"
    meho = await _meho_side()
    if meho is None:
        return "not_checked"
    realm, own = meho
    results = await asyncio.gather(
        *(_path_verdict(target, realm, path, own) for path in _KEY_LIST_PATHS),
        return_exceptions=True,
    )
    verdicts: list[_PathVerdict] = []
    for result in results:
        if isinstance(result, BaseException):
            raise result
        verdicts.append(result)
    return _combined(verdicts, own[1])
