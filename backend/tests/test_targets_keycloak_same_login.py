# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Does a Keycloak address serve the same login keys as MEHO's own login?

``meho_backplane.targets.keycloak_same_login.same_login_keys`` reads the
public key list of MEHO's own login realm (``meho``, from
``https://keycloak.test/realms/meho``) and the list of the same realm on the
target, at the root and at ``/auth``. It answers ``same_login_keys``,
``other_login_keys`` or ``not_checked``, and stores nothing.
"""

from __future__ import annotations

import asyncio
import base64
import os
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from meho_backplane.auth import jwt
from meho_backplane.auth.principal_block import PrincipalBlockedStepError
from meho_backplane.connectors.keycloak.connector import KeycloakConnector
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.settings import get_settings
from meho_backplane.targets import keycloak_same_login

from ._oidc_jwt_helpers import (
    DEFAULT_TENANT_ID,
    ISSUER,
    JWKS_URL,
    make_rsa_keypair,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._targets_helpers import _isolated_jwks_cache, _settings_env

__all__ = ["_isolated_jwks_cache", "_settings_env"]


def _base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _okp_jwk(curve: str, kid: str) -> dict[str, Any]:
    """The public entry of a made-up OKP key of *curve*, built at run time."""
    private = {
        "X25519": x25519.X25519PrivateKey,
        "Ed25519": ed25519.Ed25519PrivateKey,
        "Ed448": ed448.Ed448PrivateKey,
    }[curve]
    raw = private.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": curve, "x": _base64url(raw), "kid": kid}


def _private_part_of_another_ed25519_key() -> str:
    """The private field ``d`` of a made-up Ed25519 key, built at run time."""
    other = ed25519.Ed25519PrivateKey.generate()
    return _base64url(other.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))


def _ec_jwk(curve: str, kid: str) -> dict[str, Any]:
    """The public entry of a made-up EC key of *curve*, built at run time."""
    numbers = (
        ec.generate_private_key({"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}[curve])
        .public_key()
        .public_numbers()
    )
    size = 32 if curve == "P-256" else 48

    def part(value: int) -> str:
        return _base64url(value.to_bytes(size, "big"))

    return {"kty": "EC", "crv": curve, "x": part(numbers.x), "y": part(numbers.y), "kid": kid}


_LOGIN_KEY = make_rsa_keypair("meho-login-kid")
_OTHER_KEY = make_rsa_keypair("other-kid")
_LOOK_ALIKE = make_rsa_keypair("meho-login-kid")
_LOGIN_JWK = public_jwks(_LOGIN_KEY)["keys"][0]
_OTHER_JWK = public_jwks(_OTHER_KEY)["keys"][0]
#: A key both sides share, marked as an encryption key: it cannot sign a login.
_SHARED_ENC_JWK = {**public_jwks(make_rsa_keypair("shared-enc-kid"))["keys"][0], "use": "enc"}
#: A key both sides share, limited to encryption by ``key_ops`` and ``alg`` (no ``use``).
_SHARED_ENCRYPT_ONLY_JWK = {
    **public_jwks(make_rsa_keypair("shared-encrypt-kid"))["keys"][0],
    "key_ops": ["encrypt"],
    "alg": "RSA-OAEP",
}
#: A key-agreement key (X25519) and a signing key (Ed25519) both sides share.
_SHARED_X25519_JWK = _okp_jwk("X25519", "shared-x25519-kid")
_SHARED_ED25519_JWK = _okp_jwk("Ed25519", "shared-ed25519-kid")
#: Shared keys whose ``alg`` does not fit the key type or curve, and one whose does.
_SHARED_RSA_ES256_JWK = {
    **public_jwks(make_rsa_keypair("shared-rsa-es256-kid"))["keys"][0],
    "alg": "ES256",
}
_SHARED_P256_JWK = _ec_jwk("P-256", "shared-p256-kid")
_SHARED_P256_ES384_JWK = {**_SHARED_P256_JWK, "alg": "ES384"}
_SHARED_P256_ES256_JWK = {**_SHARED_P256_JWK, "alg": "ES256"}
_SHARED_ED25519_ED448_JWK = {**_okp_jwk("Ed25519", "shared-ed-kid"), "alg": "Ed448"}


def _number(value: int) -> str:
    """*value* as a base64url field of an entry, big-endian with no leading zero byte."""
    return _base64url(value.to_bytes((value.bit_length() + 7) // 8 or 1, "big"))


def _rsa_jwk(modulus: int, exponent: int, kid: str = "rsa-kid") -> dict[str, Any]:
    """An RSA entry with *modulus* and *exponent*, built at run time."""
    return {"kty": "RSA", "kid": kid, "n": _number(modulus), "e": _number(exponent)}


#: An entry that says it is an encryption key and holds no key.
_ENC_ENTRY_WITHOUT_KEY = {"use": "enc"}
_HOST = "kc-alias.test"

Answer = Callable[[httpx.Request], Any]


def _certs_url(path: str) -> str:
    return f"https://{_HOST}{path}/realms/meho/protocol/openid-connect/certs"


def _body(status: int, **kwargs: Any) -> Answer:
    return lambda _request: httpx.Response(status, **kwargs)


def _keys(*jwks: dict[str, Any]) -> Answer:
    return _body(200, json={"keys": list(jwks)})


def _unreachable(_request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused")


#: How long the path that gives no answer in time waits, in seconds. The test's
#: time limit per path is far below it.
_NO_ANSWER_WAIT_SECONDS = 5.0


class _NeverAnswers:
    """A path that gives no answer in time. It counts the reads that were stopped.

    A read that is not stopped gets Keycloak's answer for a realm it does not
    have, after the wait.
    """

    def __init__(self) -> None:
        self.stopped = 0

    async def __call__(self, _request: httpx.Request) -> httpx.Response:
        try:
            await asyncio.sleep(_NO_ANSWER_WAIT_SECONDS)
        except asyncio.CancelledError:
            self.stopped += 1
            raise
        return httpx.Response(404, json={"error": "Realm does not exist"})


_never_answers = _NeverAnswers()


def _blocked(_request: httpx.Request) -> httpx.Response:
    raise PrincipalBlockedStepError(unavailable=False)


def _with_leading_zero(jwk: dict[str, Any]) -> dict[str, Any]:
    """The same RSA key, its modulus written with one more leading zero byte."""
    raw = base64.urlsafe_b64decode(jwk["n"] + "=" * (-len(jwk["n"]) % 4))
    return {**jwk, "n": _base64url(b"\x00" + raw)}


def _without(jwk: dict[str, Any], name: str) -> dict[str, Any]:
    return {key: value for key, value in jwk.items() if key != name}


def _broken(jwk: dict[str, Any]) -> dict[str, Any]:
    return {**jwk, "n": "!!not-base64!!"}


#: The three 404 answers of a real Keycloak: a realm it does not have (its own
#: answer), a path it has no route for, and the HTML page of a path outside
#: ``KC_HTTP_RELATIVE_PATH``. None of them proves other keys.
_NO_REALM = _body(404, json={"error": "Realm does not exist"})
_NO_ROUTE = _body(404, json={"error": "Unable to find matching target resource method"})
_HTML_404 = _body(404, html="<html><body><h1>Resource not found</h1></body></html>")
#: A redirect on the same origin, from the root to the key list under ``/auth``.
_MOVED_TO_AUTH = _body(302, headers={"location": "/auth/realms/meho/protocol/openid-connect/certs"})

_SAME = _keys(_OTHER_JWK, _LOGIN_JWK)
_OTHER = _keys(_OTHER_JWK)
_OWN = public_jwks(_LOGIN_KEY)
_OWN_WITH_BROKEN_ENTRY = {"keys": [_LOGIN_JWK, _broken(public_jwks(_OTHER_KEY)["keys"][0])]}
_OWN_WITH_SHARED_ENC = {"keys": [_LOGIN_JWK, _SHARED_ENC_JWK]}
_OWN_WITH_SHARED_ENCRYPT_ONLY = {"keys": [_LOGIN_JWK, _SHARED_ENCRYPT_ONLY_JWK]}
_OWN_WITH_ENC_ENTRY_WITHOUT_KEY = {"keys": [_LOGIN_JWK, _ENC_ENTRY_WITHOUT_KEY]}
_TLS = {"verify_tls": False, "tls_server_name": "kc-cert.test"}

#: (root answer, ``/auth`` answer, MEHO's own list, target fields, the result).
#: The result is an answer, or the error the caller gets.
_ROWS: dict[str, tuple[Answer, Answer, dict[str, Any], dict[str, Any], Any]] = {
    "same-keys-at-root": (_SAME, _NO_REALM, _OWN, {}, "same_login_keys"),
    "same-keys-under-auth": (_HTML_404, _SAME, _OWN, {}, "same_login_keys"),
    "other-keys-at-root": (_OTHER, _NO_REALM, _OWN, {}, "other_login_keys"),
    "other-keys-under-auth-html-404-at-root": (_HTML_404, _OTHER, _OWN, {}, "other_login_keys"),
    "same-key-id-other-key": (
        _keys(public_jwks(_LOOK_ALIKE)["keys"][0]),
        _NO_REALM,
        _OWN,
        {},
        "other_login_keys",
    ),
    "same-key-other-key-id": (
        _keys({**_LOGIN_JWK, "kid": "another-kid"}),
        _NO_REALM,
        _OWN,
        {},
        "other_login_keys",
    ),
    "only-a-shared-encryption-key": (
        _keys(_OTHER_JWK, _SHARED_ENC_JWK),
        _NO_REALM,
        _OWN_WITH_SHARED_ENC,
        {},
        "other_login_keys",
    ),
    "only-a-shared-key-limited-to-encryption-by-key-ops-and-alg": (
        _keys(_OTHER_JWK, _SHARED_ENCRYPT_ONLY_JWK),
        _NO_REALM,
        _OWN_WITH_SHARED_ENCRYPT_ONLY,
        {},
        "other_login_keys",
    ),
    "only-a-shared-key-limited-to-encryption-by-key-ops": (
        _keys(_OTHER_JWK, _without(_SHARED_ENCRYPT_ONLY_JWK, "alg")),
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _without(_SHARED_ENCRYPT_ONLY_JWK, "alg")]},
        {},
        "other_login_keys",
    ),
    "only-a-shared-key-with-an-encryption-alg": (
        _keys(_OTHER_JWK, _without(_SHARED_ENCRYPT_ONLY_JWK, "key_ops")),
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _without(_SHARED_ENCRYPT_ONLY_JWK, "key_ops")]},
        {},
        "other_login_keys",
    ),
    "only-a-shared-x25519-key": (
        _keys(_OTHER_JWK, _SHARED_X25519_JWK),
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _SHARED_X25519_JWK]},
        {},
        "other_login_keys",
    ),
    "a-shared-ed25519-key": (
        _keys(_OTHER_JWK, _SHARED_ED25519_JWK),
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _SHARED_ED25519_JWK]},
        {},
        "same_login_keys",
    ),
    "a-shared-ec-key-with-its-own-alg": (
        _keys(_OTHER_JWK, _SHARED_P256_ES256_JWK),
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _SHARED_P256_ES256_JWK]},
        {},
        "same_login_keys",
    ),
    "signing-key-match-next-to-an-encryption-key": (
        _keys(_SHARED_ENC_JWK, _LOGIN_JWK),
        _NO_REALM,
        _OWN_WITH_SHARED_ENC,
        {},
        "same_login_keys",
    ),
    "no-realm-at-both-paths": (_NO_REALM, _NO_REALM, _OWN, {}, "not_checked"),
    "no-realm-and-no-route": (_NO_REALM, _NO_ROUTE, _OWN, {}, "not_checked"),
    "no-route-at-both-paths": (_NO_ROUTE, _NO_ROUTE, _OWN, {}, "not_checked"),
    "html-404-and-no-route": (_HTML_404, _NO_ROUTE, _OWN, {}, "not_checked"),
    "same-key-with-a-leading-zero-byte": (
        _keys(_with_leading_zero(_LOGIN_JWK)),
        _NO_REALM,
        _OWN,
        {},
        "same_login_keys",
    ),
    "meho-login-key-next-to-an-unreadable-entry-on-the-target": (
        _keys(_LOGIN_JWK, _broken(_OTHER_JWK)),
        _NO_REALM,
        _OWN,
        {},
        "same_login_keys",
    ),
    "unreadable-entry-on-the-target": (
        _keys(_OTHER_JWK, _broken(_OTHER_JWK)),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
    "only-an-unreadable-entry-on-the-target": (
        _keys(_broken(_OTHER_JWK)),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
    "entry-without-key-id-on-the-target": (
        _keys({**_OTHER_JWK, "kid": ""}),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
    "encryption-entry-without-key-on-the-target": (
        _keys(_ENC_ENTRY_WITHOUT_KEY),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
    "encryption-entry-without-key-on-meho-side-and-no-realm-at-both-paths": (
        _NO_REALM,
        _NO_REALM,
        _OWN_WITH_ENC_ENTRY_WITHOUT_KEY,
        {},
        "not_checked",
    ),
    "unreadable-entry-on-meho-side": (_OTHER, _NO_REALM, _OWN_WITH_BROKEN_ENTRY, {}, "not_checked"),
    "unreadable-entry-on-meho-side-and-no-realm-at-both-paths": (
        _NO_REALM,
        _NO_REALM,
        _OWN_WITH_BROKEN_ENTRY,
        {},
        "not_checked",
    ),
    "unreadable-entry-on-meho-side-but-a-match": (
        _SAME,
        _NO_REALM,
        _OWN_WITH_BROKEN_ENTRY,
        {},
        "same_login_keys",
    ),
    "match-plus-a-timeout": (_SAME, _never_answers, _OWN, {}, "same_login_keys"),
    "match-plus-no-connection": (_unreachable, _SAME, _OWN, {}, "same_login_keys"),
    "other-keys-plus-a-timeout": (_OTHER, _never_answers, _OWN, {}, "not_checked"),
    "other-keys-plus-a-server-error": (_OTHER, _body(503), _OWN, {}, "not_checked"),
    "no-connection": (_unreachable, _unreachable, _OWN, {}, "not_checked"),
    "not-json": (_body(200, text="<html></html>"), _NO_REALM, _OWN, {}, "not_checked"),
    "empty-key-list": (_keys(), _NO_REALM, _OWN, {}, "not_checked"),
    "block-refusal-is-raised": (_blocked, _SAME, _OWN, {}, PrincipalBlockedStepError),
    "target-tls-settings-are-used": (_SAME, _NO_REALM, _OWN, _TLS, "same_login_keys"),
    "redirect-to-the-other-path": (_MOVED_TO_AUTH, _OTHER, _OWN, {}, "not_checked"),
    "redirect-and-no-realm": (_MOVED_TO_AUTH, _NO_REALM, _OWN, {}, "not_checked"),
    "redirect-plus-a-match": (_MOVED_TO_AUTH, _SAME, _OWN, {}, "same_login_keys"),
    "own-key-id-and-public-value-with-a-private-field-of-another-key": (
        _keys(_OTHER_JWK, {**_SHARED_ED25519_JWK, "d": _private_part_of_another_ed25519_key()}),
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _SHARED_ED25519_JWK]},
        {},
        "not_checked",
    ),
    "public-value-that-is-no-point-of-the-curve": (
        _keys(_OTHER_JWK, {**_SHARED_P256_JWK, "y": _SHARED_P256_JWK["x"]}),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
    "ed25519-value-of-32-bytes-0xff": (
        _keys(_OTHER_JWK, {**_SHARED_ED25519_JWK, "x": _base64url(b"\xff" * 32)}),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
    "rsa-modulus-2-to-the-2047": (
        _keys(_OTHER_JWK, _rsa_jwk(2**2047, 65537)),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
    "public-value-of-the-wrong-length": (
        _keys(_OTHER_JWK, {**_SHARED_ED25519_JWK, "x": _base64url(os.urandom(31))}),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    ),
}

#: The private fields of a key entry. A public key list holds none of them.
_PRIVATE_FIELDS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")

for _field in _PRIVATE_FIELDS:
    _made_up = _base64url(os.urandom(32))
    _ROWS[f"private-field-{_field}-on-meho-side"] = (
        _NO_REALM,
        _NO_REALM,
        {"keys": [_LOGIN_JWK, {**_OTHER_JWK, _field: _made_up}]},
        {},
        "not_checked",
    )
    _ROWS[f"private-field-{_field}-on-the-target"] = (
        _keys(_OTHER_JWK, {**_LOGIN_JWK, _field: _made_up}),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    )

#: One field of an entry with a JSON type the standard does not give it.
_WRONG_TYPES: dict[str, Any] = {
    "kty": 7,
    "use": ["sig"],
    "alg": ["RS256"],
    "kid": 7,
    "crv": ["P-256"],
    "key_ops": "verify",
    "n": 7,
}

#: Entries whose signature algorithm does not fit the key type or curve.
_ALG_MISFITS: dict[str, dict[str, Any]] = {
    "rsa-key-with-an-ec-alg": _SHARED_RSA_ES256_JWK,
    "p256-key-with-the-alg-of-p384": _SHARED_P256_ES384_JWK,
    "ed25519-key-with-the-alg-of-ed448": _SHARED_ED25519_ED448_JWK,
}

for _name, _misfit in _ALG_MISFITS.items():
    _ROWS[f"a-shared-{_name}"] = (
        _keys(_OTHER_JWK, _misfit),
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _misfit]},
        {},
        "not_checked",
    )
    _ROWS[f"{_name}-on-meho-side"] = (
        _NO_REALM,
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _misfit]},
        {},
        "not_checked",
    )
    _ROWS[f"{_name}-on-the-target"] = (
        _keys(_OTHER_JWK, _misfit),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    )
    _ROWS[f"{_name}-on-the-target-plus-a-match"] = (
        _SAME,
        _keys(_misfit),
        _OWN,
        {},
        "same_login_keys",
    )

#: Marks that say a key cannot sign a login. They decide only which of MEHO's
#: own keys count; on the target, MEHO's login key with any of them is a match.
_NO_SIGNING_MARKS: dict[str, dict[str, Any]] = {
    "use-enc": {"use": "enc"},
    "key-ops-encrypt": {"key_ops": ["encrypt"]},
    "alg-none": {"alg": "none"},
    "alg-in-lower-case": {"alg": "rs256"},
}

for _name, _marks in _NO_SIGNING_MARKS.items():
    _ROWS[f"meho-login-key-on-the-target-with-{_name}"] = (
        _keys(_OTHER_JWK, {**_LOGIN_JWK, **_marks}),
        _NO_REALM,
        _OWN,
        {},
        "same_login_keys",
    )

for _field, _value in _WRONG_TYPES.items():
    _bad_login = {**_LOGIN_JWK, _field: _value}
    _bad_other = {**_OTHER_JWK, _field: _value}
    _ROWS[f"{_field}-of-wrong-type-on-meho-side"] = (
        _NO_REALM,
        _NO_REALM,
        {"keys": [_LOGIN_JWK, _bad_other]},
        {},
        "not_checked",
    )
    _ROWS[f"{_field}-of-wrong-type-on-the-target"] = (
        _keys(_OTHER_JWK, _bad_login),
        _NO_REALM,
        _OWN,
        {},
        "not_checked",
    )
    _ROWS[f"{_field}-of-wrong-type-on-the-target-plus-a-match"] = (
        _SAME,
        _keys(_bad_login),
        _OWN,
        {},
        "same_login_keys",
    )


def _target(**more: Any) -> TargetORM:
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "tenant_id": uuid.UUID(DEFAULT_TENANT_ID),
        "name": "kc",
        "product": "keycloak",
        "host": _HOST,
        "port": None,
        "fqdn": None,
        "tls_server_name": None,
        "verify_tls": True,
        "tls_ca_pin": None,
        "extras": {"managed_realm": "apps"},
    }
    return TargetORM(**{**values, **more})


@pytest.fixture
def built_for(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[Any]]:
    """The targets the connector built its clients for (they carry the TLS settings)."""
    built: list[Any] = []
    build = KeycloakConnector._build_http_client

    def spy(self: KeycloakConnector, target: Any) -> httpx.AsyncClient:
        built.append(target)
        return build(self, target)

    monkeypatch.setattr(KeycloakConnector, "_build_http_client", spy)
    yield built


@pytest.fixture(autouse=True)
def _no_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The check opens no database session and asks for no credential.

    A use is counted here and checked after the test, so the check's own
    error handling cannot hide it.
    """
    used: list[str] = []

    def refuse(name: str) -> Callable[..., Any]:
        def refused(*_args: Any, **_kwargs: Any) -> Any:
            used.append(name)
            raise RuntimeError(f"the login key check must not use {name}")

        return refused

    monkeypatch.setattr("meho_backplane.db.engine.get_sessionmaker", refuse("a database session"))
    monkeypatch.setattr(KeycloakConnector, "auth_headers", refuse("a credential"))
    monkeypatch.setattr(keycloak_same_login, "_PATH_READ_LIMIT_SECONDS", 0.2)
    monkeypatch.setattr(_never_answers, "stopped", 0)
    yield
    assert used == []


@pytest.fixture
def clients(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[httpx.AsyncClient]]:
    """The clients the connector built for the check."""
    built: list[httpx.AsyncClient] = []
    build = KeycloakConnector._build_http_client

    def spy(self: KeycloakConnector, target: Any) -> httpx.AsyncClient:
        built.append(build(self, target))
        return built[-1]

    monkeypatch.setattr(KeycloakConnector, "_build_http_client", spy)
    yield built


def _mock(
    router: respx.MockRouter, root: Answer, auth: Answer, own: dict[str, Any]
) -> list[httpx.Request]:
    """Answer MEHO's own list with *own* and the target's two paths; return what the target got.

    A request is kept when it is sent, so one that never gets an answer counts too.
    """
    sent: list[httpx.Request] = []

    def keep(answer: Answer) -> Answer:
        def side_effect(request: httpx.Request) -> Any:
            sent.append(request)
            return answer(request)

        return side_effect

    mock_discovery_and_jwks(router, own)
    router.get(_certs_url("")).mock(side_effect=keep(root))
    router.get(_certs_url("/auth")).mock(side_effect=keep(auth))
    return sent


@pytest.mark.parametrize(
    ("root", "auth", "own", "fields", "result"), list(_ROWS.values()), ids=list(_ROWS)
)
async def test_the_answer_for_each_pair_of_path_answers(
    root: Answer,
    auth: Answer,
    own: dict[str, Any],
    fields: dict[str, Any],
    result: Any,
    built_for: list[Any],
) -> None:
    target = _target(**fields)

    with respx.mock as router:
        sent = _mock(router, root, auth, own)
        if isinstance(result, type):
            with pytest.raises(result):
                await keycloak_same_login.same_login_keys(target)
        else:
            assert await keycloak_same_login.same_login_keys(target) == result

    assert sorted(request.url.path for request in sent) == [
        "/auth/realms/meho/protocol/openid-connect/certs",
        "/realms/meho/protocol/openid-connect/certs",
    ]
    # The time limit stopped each read that got no answer in time.
    assert _never_answers.stopped == [root, auth].count(_never_answers)
    assert built_for == [target, target]
    server_name = fields.get("tls_server_name")
    assert all(request.extensions.get("sni_hostname") == server_name for request in sent)


async def test_meho_own_keys_are_read_again_on_each_call() -> None:
    # The login cache holds a retired key; MEHO's login address serves the new one.
    jwt._jwks_cache = public_jwks(_OTHER_KEY)
    jwt._jwks_fetched_at = time.monotonic()
    target = _target()

    with respx.mock as router:
        _mock(router, _SAME, _NO_REALM, _OWN)
        assert await keycloak_same_login.same_login_keys(target) == "same_login_keys"
        # MEHO's login now serves another key: the next call sees it.
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=public_jwks(_LOOK_ALIKE)))
        assert await keycloak_same_login.same_login_keys(target) == "other_login_keys"
        own_reads = [call for call in router.calls if str(call.request.url) == JWKS_URL]

    assert len(own_reads) == 2


async def test_no_credential_is_sent_to_the_target() -> None:
    target = _target(port=8443)

    with respx.mock as router:
        mock_discovery_and_jwks(router, _OWN)
        router.get(f"https://{_HOST}:8443/realms/meho/protocol/openid-connect/certs").mock(
            side_effect=_SAME
        )
        router.get(f"https://{_HOST}:8443/auth/realms/meho/protocol/openid-connect/certs").mock(
            side_effect=_NO_REALM
        )
        assert await keycloak_same_login.same_login_keys(target) == "same_login_keys"
        sent = [call.request for call in router.calls if call.request.url.host == _HOST]

    assert len(sent) == 2
    for request in sent:
        assert "authorization" not in request.headers
        assert "cookie" not in request.headers
        assert request.content == b""


async def test_a_redirect_is_not_followed_and_no_cookie_is_kept(
    clients: list[httpx.AsyncClient],
) -> None:
    # Both answers set a cookie for the whole host. The root answer is a
    # redirect on the same origin, to an address that serves MEHO's own keys.
    cookie = {"set-cookie": "route=one; Path=/"}
    moved = f"https://{_HOST}/moved/certs"

    with respx.mock(assert_all_called=False) as router:
        sent = _mock(
            router,
            _body(302, headers={"location": "/moved/certs", **cookie}),
            _body(404, json={"error": "Realm does not exist"}, headers=cookie),
            _OWN,
        )
        followed = router.get(moved).mock(side_effect=_SAME)
        assert await keycloak_same_login.same_login_keys(_target()) == "not_checked"
        to_target = [call.request for call in router.calls if call.request.url.host == _HOST]

    assert followed.call_count == 0
    assert len(sent) == 2
    assert len(to_target) == 2
    assert all("cookie" not in request.headers for request in to_target)
    assert len(clients) == 2
    assert all(len(client.cookies.jar) == 0 for client in clients)


async def test_a_redirect_on_meho_own_key_list_is_not_followed() -> None:
    moved = "https://keycloak.test/moved/certs"

    with respx.mock(assert_all_called=False) as router:
        sent = _mock(router, _SAME, _NO_REALM, _OWN)
        router.get(JWKS_URL).mock(
            return_value=httpx.Response(
                302, headers={"location": moved, "set-cookie": "route=one; Path=/"}
            )
        )
        followed = router.get(moved).mock(return_value=httpx.Response(200, json=_OWN))
        assert await keycloak_same_login.same_login_keys(_target()) == "not_checked"

    assert followed.call_count == 0
    assert sent == []


@pytest.mark.parametrize(
    ("fields", "address"),
    [
        ({}, "https://kc-alias.test"),
        (
            {"port": 8443, "tls_server_name": "kc-cert.test"},
            "https://kc-alias.test:8443 kc-cert.test",
        ),
        ({"extras": {"scheme": "http"}}, "http://kc-alias.test"),
        ({"host": "fd00::10", "port": 8443}, "https://[fd00::10]:8443"),
        ({"extras": {"scheme": "ftp"}}, None),
        ({"product": "linux"}, None),
    ],
    ids=["https", "port-and-server-name", "http", "ipv6", "unknown-scheme", "other-product"],
)
def test_login_address(fields: dict[str, Any], address: str | None) -> None:
    assert keycloak_same_login.login_address(_target(**fields)) == address


async def test_a_target_of_another_product_is_not_checked() -> None:
    with respx.mock as router:
        mock_discovery_and_jwks(router, _OWN)
        answer = await keycloak_same_login.same_login_keys(_target(product="linux"))
        assert router.calls.call_count == 0

    assert answer == "not_checked"


async def test_a_bare_ipv6_target_is_read_in_bracket_form() -> None:
    target = _target(host="fd00::10")

    with respx.mock as router:
        mock_discovery_and_jwks(router, _OWN)
        base = "https://[fd00::10]"
        router.get(f"{base}/realms/meho/protocol/openid-connect/certs").mock(side_effect=_SAME)
        router.get(f"{base}/auth/realms/meho/protocol/openid-connect/certs").mock(
            side_effect=_NO_REALM
        )
        assert await keycloak_same_login.same_login_keys(target) == "same_login_keys"
        sent = [call.request for call in router.calls if call.request.url.host == "fd00::10"]

    assert len(sent) == 2


#: The cloud metadata address: the address check of a target always refuses it.
_REFUSED_HOST = "169.254.169.254"


async def _address_check_refusal() -> httpx.ConnectError:
    """The error the address check of the target raises for a refused address."""
    with pytest.raises(httpx.ConnectError) as caught:
        await KeycloakConnector()._ephemeral_http_client(_target(host=_REFUSED_HOST))
    assert getattr(caught.value, "refusal", None) is not None
    return caught.value


async def test_the_address_check_refusal_on_the_target_reaches_the_caller() -> None:
    with respx.mock as router:
        mock_discovery_and_jwks(router, _OWN)
        with pytest.raises(httpx.ConnectError) as caught:
            await keycloak_same_login.same_login_keys(_target(host=_REFUSED_HOST))
        assert all(call.request.url.host != _REFUSED_HOST for call in router.calls)

    assert getattr(caught.value, "refusal", None) is not None


@pytest.mark.parametrize("kind", ["block-list", "address-check"])
async def test_a_refusal_on_the_read_of_meho_own_keys_reaches_the_caller(kind: str) -> None:
    refusal: Exception = (
        PrincipalBlockedStepError(unavailable=False)
        if kind == "block-list"
        else await _address_check_refusal()
    )

    def refuse(_request: httpx.Request) -> httpx.Response:
        raise refusal

    with respx.mock as router:
        _mock(router, _SAME, _NO_REALM, _OWN)
        router.get(JWKS_URL).mock(side_effect=refuse)
        with pytest.raises(type(refusal)) as caught:
            await keycloak_same_login.same_login_keys(_target())

    assert caught.value is refusal


def _no_realm_in_issuer_or_discovery(monkeypatch: pytest.MonkeyPatch, admin_address: str) -> None:
    """Neither the issuer address nor the discovery document names a realm."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/")
    monkeypatch.setenv("KEYCLOAK_DISCOVERY_URL", "https://keycloak.test/oidc")
    get_settings.cache_clear()
    settings = get_settings().model_copy(update={"keycloak_admin_url": admin_address})
    monkeypatch.setattr(keycloak_same_login, "read_settings", lambda: settings)


@pytest.mark.parametrize(
    "admin_address",
    [
        "https://keycloak.test/admin/realms/meho",
        "https://keycloak.test/admin/realms/meho/",
        "http://keycloak.test:8080/auth/admin/realms/meho",
        "https://[fd00::10]:8443/admin/realms/meho",
        "HTTPS://keycloak.test/admin/realms/me%68o",
        "http://meho-keycloak:8080/admin/realms/meho",
    ],
    ids=[
        "plain",
        "slash-at-the-end",
        "port-and-base-path",
        "ipv6",
        "encoded-letter",
        "host-with-a-dash",
    ],
)
async def test_the_login_realm_can_come_from_the_admin_address(
    monkeypatch: pytest.MonkeyPatch, admin_address: str
) -> None:
    # Neither the issuer address nor the discovery document names a realm; the
    # admin address does.
    _no_realm_in_issuer_or_discovery(monkeypatch, admin_address)

    with respx.mock as router:
        router.get("https://keycloak.test/oidc/.well-known/openid-configuration").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issuer": "https://keycloak.test/oidc",
                    "jwks_uri": "https://keycloak.test/oidc/certs",
                },
            )
        )
        router.get("https://keycloak.test/oidc/certs").mock(
            return_value=httpx.Response(200, json=_OWN)
        )
        router.get(_certs_url("")).mock(side_effect=_SAME)
        router.get(_certs_url("/auth")).mock(side_effect=_NO_REALM)
        assert await keycloak_same_login.same_login_keys(_target()) == "same_login_keys"
        sent = [call.request for call in router.calls if call.request.url.host == _HOST]

    assert len(sent) == 2


#: A well-formed admin address in parts, and one part of it that the reader
#: cannot read. Each bad address is put together from the parts at run time.
_ADMIN_PARTS = {
    "scheme": "https",
    "host": "keycloak.test",
    "port": "",
    "path": "/admin/realms/meho",
    "rest": "",
}
_CONTROL_SIGNS = {"nul": 0, "tab": 9, "line-feed": 10, "carriage-return": 13, "delete": 127}
_BAD_ADMIN_PARTS: dict[str, dict[str, str]] = {
    "bracket-not-closed": {"host": "[" + "fd00::10"},
    "bracket-not-opened": {"host": "fd00::10" + "]"},
    "brackets-around-nothing": {"host": "[" + "]"},
    "brackets-around-a-name": {"host": "[" + "keycloak.test" + "]"},
    "empty-host": {"host": ""},
    "empty-host-with-a-port": {"host": "", "port": ":8443"},
    "port-that-is-a-word": {"port": ":" + "port"},
    "port-with-a-letter": {"port": ":" + "84a3"},
    "port-with-a-sign": {"port": ":" + "-1"},
    "port-too-large": {"port": ":" + str(2**16)},
    "port-zero": {"port": ":" + "0"},
    "port-without-number": {"port": ":"},
    **{
        f"scheme-{scheme or 'empty'}": {"scheme": scheme}
        for scheme in ("ftp", "file", "ws", "javascript", "htt", "")
    },
    **{
        f"{name}-in-the-{part}": {part: _ADMIN_PARTS[part][:6] + chr(code) + _ADMIN_PARTS[part][6:]}
        for name, code in _CONTROL_SIGNS.items()
        for part in ("host", "path")
    },
    "space-in-the-path": {"path": "/admin/realms/me ho"},
    "encoded-control-sign-in-the-realm": {"path": "/admin/realms/me" + "%0A" + "ho"},
    "half-an-encoded-sign": {"path": "/admin/realms/meho" + "%4"},
    "encoded-slash-in-the-realm": {"path": "/admin/realms/me" + "%2F" + "ho"},
    "encoded-bytes-that-are-no-text": {"path": "/admin/realms/me" + "%FF" + "ho"},
    "admin-part-in-capital-letters": {"path": "/ADMIN/REALMS/meho"},
    "no-realm": {"path": "/admin/realms"},
    "empty-realm": {"path": "/admin/realms//"},
    "no-admin-part": {"path": "/realms/meho"},
    "more-after-the-realm": {"path": "/admin/realms/meho/users"},
    "user-name-in-the-address": {"host": "admin@keycloak.test"},
    "query": {"rest": "?realm=meho"},
    "fragment": {"rest": "#meho"},
}


def _admin_address(**parts: str) -> str:
    made = {**_ADMIN_PARTS, **parts}
    return f"{made['scheme']}://{made['host']}{made['port']}{made['path']}{made['rest']}"


@pytest.mark.parametrize("issuer_names_the_realm", [True, False], ids=["issuer", "no-issuer"])
@pytest.mark.parametrize("parts", list(_BAD_ADMIN_PARTS.values()), ids=list(_BAD_ADMIN_PARTS))
async def test_an_admin_address_that_cannot_be_read_in_full_is_not_checked(
    monkeypatch: pytest.MonkeyPatch, parts: dict[str, str], issuer_names_the_realm: bool
) -> None:
    admin_address = _admin_address(**parts)
    if issuer_names_the_realm:
        settings = get_settings().model_copy(update={"keycloak_admin_url": admin_address})
        monkeypatch.setattr(keycloak_same_login, "read_settings", lambda: settings)
    else:
        _no_realm_in_issuer_or_discovery(monkeypatch, admin_address)

    with respx.mock(assert_all_called=False) as router:
        _mock(router, _SAME, _NO_REALM, _OWN)
        router.get("https://keycloak.test/oidc/.well-known/openid-configuration").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issuer": "https://keycloak.test/oidc",
                    "jwks_uri": "https://keycloak.test/oidc/certs",
                },
            )
        )
        router.get("https://keycloak.test/oidc/certs").mock(
            return_value=httpx.Response(200, json=_OWN)
        )
        assert await keycloak_same_login.same_login_keys(_target()) == "not_checked"
        assert router.calls.call_count == 0


async def test_the_realm_the_discovery_names_wins_over_the_admin_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The issuer address has no realms part; discovery names the login realm
    # ``meho``, and the admin address names another realm.
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/")
    monkeypatch.setenv("KEYCLOAK_DISCOVERY_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_ADMIN_URL", "https://keycloak.test/admin/realms/management")
    get_settings.cache_clear()

    with respx.mock as router:
        sent = _mock(router, _SAME, _NO_REALM, _OWN)
        assert await keycloak_same_login.same_login_keys(_target()) == "same_login_keys"
        to_target = [call.request for call in router.calls if call.request.url.host == _HOST]

    assert len(sent) == 2
    assert len(to_target) == 2


async def test_meho_own_list_with_only_an_encryption_entry_without_key_is_not_checked() -> None:
    with respx.mock as router:
        mock_discovery_and_jwks(router, {"keys": [_ENC_ENTRY_WITHOUT_KEY]})
        router.get(_certs_url("")).mock(side_effect=_NO_REALM)
        router.get(_certs_url("/auth")).mock(side_effect=_NO_REALM)
        assert await keycloak_same_login.same_login_keys(_target()) == "not_checked"


@pytest.mark.parametrize(
    ("base", "realm"),
    [("", "realms"), ("/realms", "staff")],
    ids=["realm-named-realms", "base-path-named-realms"],
)
async def test_the_login_realm_is_the_path_part_before_the_key_list_tail(
    monkeypatch: pytest.MonkeyPatch, base: str, realm: str
) -> None:
    # The issuer address has no realms part; discovery names the login realm,
    # under a Keycloak whose base path may itself be ``/realms``.
    issuer = f"https://keycloak.test{base}/realms/{realm}"
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/")
    monkeypatch.setenv("KEYCLOAK_DISCOVERY_URL", issuer)
    monkeypatch.setenv("KEYCLOAK_ADMIN_URL", "")
    get_settings.cache_clear()
    own_certs = f"{issuer}/protocol/openid-connect/certs"
    target_certs = f"https://{_HOST}{{}}/realms/{realm}/protocol/openid-connect/certs"

    with respx.mock as router:
        router.get(f"{issuer}/.well-known/openid-configuration").mock(
            return_value=httpx.Response(200, json={"issuer": issuer, "jwks_uri": own_certs})
        )
        router.get(own_certs).mock(return_value=httpx.Response(200, json=_OWN))
        router.get(target_certs.format("")).mock(side_effect=_SAME)
        router.get(target_certs.format("/auth")).mock(side_effect=_NO_REALM)
        assert await keycloak_same_login.same_login_keys(_target()) == "same_login_keys"
        sent = [call.request.url.path for call in router.calls if call.request.url.host == _HOST]

    assert sorted(sent) == [
        f"/auth/realms/{realm}/protocol/openid-connect/certs",
        f"/realms/{realm}/protocol/openid-connect/certs",
    ]


async def _answer_for_one_target_entry(entry: dict[str, Any]) -> str:
    """The answer when the target's root list holds another key and *entry*.

    MEHO's own list is the login key; the ``/auth`` path has no such realm.
    """
    with respx.mock as router:
        _mock(router, _keys(_OTHER_JWK, entry), _NO_REALM, _OWN)
        return await keycloak_same_login.same_login_keys(_target())


#: The primes of the Edwards curves of RFC 8032. The two functions below are the
#: RFC's own decoding (sections 5.1.3 and 5.2.3): the test uses them to find
#: bytes that are no point; the check under test uses another way.
_ED25519_P = 2**255 - 19
_ED448_P = 2**448 - 2**224 - 1


def _rfc_ed25519_decodes(raw: bytes) -> bool:
    p, d = _ED25519_P, -121665 * pow(121666, -1, _ED25519_P) % _ED25519_P
    number = int.from_bytes(raw, "little")
    y, sign = number & (2**255 - 1), number >> 255
    if y >= p:
        return False
    u, v = (y * y - 1) % p, (d * y * y + 1) % p
    x = u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p) % p
    if v * x * x % p == (-u) % p:
        x = x * pow(2, (p - 1) // 4, p) % p
    if v * x * x % p != u:
        return False
    return not (x == 0 and sign == 1)


def _rfc_ed448_decodes(raw: bytes) -> bool:
    p, d = _ED448_P, -39081 % _ED448_P
    number = int.from_bytes(raw, "little")
    y, sign = number & ~(1 << 455), number >> 455
    if y >= p:
        return False
    u, v = (y * y - 1) % p, (d * y * y - 1) % p
    x = pow(u, 3, p) * v * pow(pow(u, 5, p) * pow(v, 3, p), (p - 3) // 4, p) % p
    if v * x * x % p != u:
        return False
    return not (x == 0 and sign == 1)


def _bad_edwards_values(size: int, p: int, decodes: Callable[[bytes], bool]) -> list[bytes]:
    """Public values of *size* bytes that are no point, built at run time.

    Every y from p up (the encoding allows no such y), y = 1 and y = p - 1
    with the sign bit set (their x is 0, which has no sign), all bits set,
    and random bytes the RFC's decoding refuses.
    """
    sign = 1 << (8 * size - 1)
    numbers = [*range(p, min(p + 19, sign)), sign - 1]
    numbers += [y | sign for y in numbers] + [1 | sign, (p - 1) | sign]
    values = [number.to_bytes(size, "little") for number in numbers]
    while len(values) < len(numbers) + 16:
        raw = os.urandom(size)
        if not decodes(raw):
            values.append(raw)
    assert not any(decodes(value) for value in values)
    return values


@pytest.mark.parametrize(
    ("curve", "values"),
    [
        ("Ed25519", lambda: _bad_edwards_values(32, _ED25519_P, _rfc_ed25519_decodes)),
        ("Ed448", lambda: _bad_edwards_values(57, _ED448_P, _rfc_ed448_decodes)),
    ],
    ids=["Ed25519", "Ed448"],
)
async def test_an_okp_public_value_that_is_no_point_is_not_checked(
    curve: str, values: Callable[[], list[bytes]]
) -> None:
    good = _okp_jwk(curve, f"{curve}-kid")
    assert await _answer_for_one_target_entry(good) == "other_login_keys"
    for value in values():
        entry = {**good, "x": _base64url(value)}
        assert await _answer_for_one_target_entry(entry) == "not_checked", value.hex()


async def test_rsa_numbers_that_form_no_real_key_are_not_checked() -> None:
    # Real moduli of 2048 and 1024 bits (1024 is the smallest MEHO reads) and
    # bad pairs built from them at run time.
    real = int.from_bytes(
        base64.urlsafe_b64decode(_OTHER_JWK["n"] + "=" * (-len(_OTHER_JWK["n"]) % 4)), "big"
    )
    smallest = rsa.generate_private_key(65537, 1024).public_key().public_numbers().n
    assert smallest.bit_length() == 1024
    for modulus in (real, smallest):
        assert await _answer_for_one_target_entry(_rsa_jwk(modulus, 65537)) == "other_login_keys"
    even = int.from_bytes(os.urandom(256), "big") | 1 << 2047
    bad_pairs = [
        (2**2047, 65537),
        (real - 1, 65537),
        (real * 2, 65537),
        (even & ~1, 65537),
        (smallest - 1, 65537),
        (smallest >> 1 | 1, 65537),
        (2**1023 - 1, 65537),
        (int.from_bytes(os.urandom(64), "big") | 1, 3),
        *((real, exponent) for exponent in (0, 1, 2, 4, 65536, 65538)),
    ]
    for modulus, exponent in bad_pairs:
        answer = await _answer_for_one_target_entry(_rsa_jwk(modulus, exponent))
        assert answer == "not_checked", (modulus.bit_length(), modulus % 2, exponent)


def _host_names() -> dict[str, tuple[str, bool]]:
    """Host names put together from parts at run time: name -> (host, readable)."""
    part, longest, too_long = "keycloak", "k" * 63, "k" * 64
    good = {
        "one-part": [part],
        "two-parts": [part, "test"],
        "final-dot": [part, "test", ""],
        "dash-inside": ["kc-" + "one", "test"],
        "digits": ["kc1", "2test"],
        "part-of-63-signs": [longest, "test"],
        "ipv4-form": ["10", "0", "0", "1"],
    }
    bad = {
        "two-dots": [part, "", "test"],
        "two-final-dots": [part, "test", "", ""],
        "dot-at-the-start": ["", part, "test"],
        "only-a-dot": ["", ""],
        "part-of-64-signs": [too_long, "test"],
        "part-starts-with-dash": ["-" + part, "test"],
        "part-ends-with-dash": [part + "-", "test"],
        "last-part-only-a-dash": [part, "-"],
        "underscore": [part + "_" + "one", "test"],
    }
    names = {key: (".".join(parts), True) for key, parts in good.items()}
    names.update({key: (".".join(parts), False) for key, parts in bad.items()})
    names["empty-name"] = ("", False)
    return names


async def test_each_admin_address_host_name_is_checked_part_by_part(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, (host, readable) in _host_names().items():
        _no_realm_in_issuer_or_discovery(monkeypatch, _admin_address(host=host))
        with respx.mock(assert_all_called=False) as router:
            _mock(router, _SAME, _NO_REALM, _OWN)
            router.get("https://keycloak.test/oidc/.well-known/openid-configuration").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "issuer": "https://keycloak.test/oidc",
                        "jwks_uri": "https://keycloak.test/oidc/certs",
                    },
                )
            )
            router.get("https://keycloak.test/oidc/certs").mock(
                return_value=httpx.Response(200, json=_OWN)
            )
            answer = await keycloak_same_login.same_login_keys(_target())
            calls = router.calls.call_count
        if readable:
            assert (answer, calls) == ("same_login_keys", 4), name
        else:
            # No request at all: not to MEHO's own login, not to the target.
            assert (answer, calls) == ("not_checked", 0), name
