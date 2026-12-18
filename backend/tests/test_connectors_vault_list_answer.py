# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Vault list ops fail closed on a missing mount and on a broken answer.

Vault answers a LIST that finds nothing with ``404`` and ``{"errors": []}``,
and a LIST on a mount that does not exist with ``404`` and an error text.
Only the first is an empty list. Every list op must raise on the second, on
a ``404`` with no JSON body, and on a ``200`` answer without a ``data.keys``
list of names, never return ``[]``. No part of the Vault answer may show up
in the error.
"""

from __future__ import annotations

import secrets
import threading
import traceback
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from uuid import UUID

import hvac
import hvac.exceptions
import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.vault.list_answer import (
    VaultListAnswerError,
    list_keys,
    list_or_empty,
)
from meho_backplane.connectors.vault.ops import vault_kv_list
from meho_backplane.connectors.vault.ops_auth_jwt import vault_auth_jwt_role_list
from meho_backplane.connectors.vault.ops_identity import vault_identity_list
from meho_backplane.connectors.vault.ops_identity_oidc import (
    vault_identity_oidc_key_list,
    vault_identity_oidc_role_list,
)
from meho_backplane.connectors.vault.ops_token import vault_token_list_accessors
from meho_backplane.connectors.vault.ops_token_role import vault_token_role_list
from meho_backplane.settings import get_settings

from ._vault_fakes import _FakeClient, empty_list_404, install_fake_client, missing_mount_404

#: A made-up secret. It must never show up in an error text or traceback.
_CANARY = f"canary-{secrets.token_hex(8)}"
_TENANT = UUID("00000000-0000-0000-0000-000000004848")
#: In the default tenant-scope layout (``secret/tenants/{tenant_id}/``).
_KV_PATH = f"tenants/{_TENANT}/app"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _operator() -> Operator:
    return Operator(
        sub="test-operator",
        name=None,
        email=None,
        raw_jwt="fake.jwt.value",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
    )


def _assert_holds_no_canary(exc: BaseException) -> None:
    text = "".join(traceback.format_exception(exc))
    assert _CANARY not in text
    assert _CANARY not in repr(exc)
    assert exc.__cause__ is None
    assert exc.__context__ is None


# ---------------------------------------------------------------------------
# list_keys: the shape of a 200 answer
# ---------------------------------------------------------------------------


def test_list_keys_returns_the_names() -> None:
    assert list_keys({"data": {"keys": ["a", "b/"]}}) == ["a", "b/"]
    assert list_keys({"data": {"keys": []}}) == []


_BROKEN_ANSWERS: list[Any] = [
    None,
    "",
    [],
    _CANARY,
    {},
    {"data": None},
    {"data": [_CANARY]},
    {"data": {}},
    {"data": {"keys": None}},
    {"data": {"keys": _CANARY}},
    {"data": {"keys": {_CANARY: 1}}},
    {"data": {"keys": ["ok", 1]}},
    {"data": {"keys": ["ok", None]}},
    {"data": {"keys": ["ok", {"value": _CANARY}]}},
]


@pytest.mark.parametrize("payload", _BROKEN_ANSWERS)
def test_list_keys_raises_on_a_broken_answer(payload: Any) -> None:
    with pytest.raises(VaultListAnswerError) as info:
        list_keys(payload)
    _assert_holds_no_canary(info.value)


# ---------------------------------------------------------------------------
# list_or_empty: which 404 is an empty list
# ---------------------------------------------------------------------------


def _raises(exc: Exception) -> Callable[[], Any]:
    def call() -> Any:
        raise exc

    return call


async def test_empty_list_404_is_an_empty_list() -> None:
    assert await list_or_empty(_raises(empty_list_404())) == []


@pytest.mark.parametrize(
    "exc",
    [
        missing_mount_404(f"nope/metadata/{_CANARY}"),
        # A 404 with no JSON body: hvac keeps no ``json``.
        hvac.exceptions.InvalidPath(_CANARY, method="list", url=""),
        # A 404 body that holds more than Vault's empty answer.
        hvac.exceptions.InvalidPath(
            errors=[], json={"errors": [], "data": _CANARY}, method="list", url=""
        ),
        hvac.exceptions.InvalidPath(errors=[], json={"errors": None}, method="list", url=""),
        hvac.exceptions.InvalidPath(errors=[], json=[], method="list", url=""),
    ],
)
async def test_any_other_404_raises_with_a_fixed_text(exc: Exception) -> None:
    with pytest.raises(hvac.exceptions.InvalidPath) as info:
        await list_or_empty(_raises(exc))
    assert info.value is not exc
    assert "the list is unknown, not empty" in str(info.value)
    _assert_holds_no_canary(info.value)


@pytest.mark.parametrize(
    "exc",
    [
        hvac.exceptions.Forbidden("permission denied"),
        hvac.exceptions.InternalServerError("internal error"),
        hvac.exceptions.VaultDown("Vault is sealed"),
        TimeoutError("read timed out"),
    ],
)
async def test_other_errors_raise_unchanged(exc: Exception) -> None:
    with pytest.raises(type(exc)) as info:
        await list_or_empty(_raises(exc))
    assert info.value is exc


# ---------------------------------------------------------------------------
# The real hvac client against a small HTTP server with Vault's answers
# ---------------------------------------------------------------------------

#: LIST path -> (status, content type, body), as Vault sends them.
_WIRE_ANSWERS: dict[str, tuple[int, str, bytes]] = {
    "/v1/kv/metadata/full": (200, "application/json", b'{"data": {"keys": ["a", "b/"]}}'),
    "/v1/kv/metadata/empty": (404, "application/json", b'{"errors": []}'),
    "/v1/nope/metadata/app": (
        404,
        "application/json",
        b'{"errors": ["no handler for route \\"nope/metadata/app\\". route entry not found."]}',
    ),
    "/v1/kv/metadata/plain": (404, "text/plain", b"404 page not found"),
    "/v1/kv/metadata/broken": (200, "application/json", b'{"data": {}}'),
}


@pytest.fixture
def wire_client() -> Iterator[hvac.Client]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_LIST(self) -> None:
            status, content_type, body = _WIRE_ANSWERS[self.path.split("?", 1)[0]]
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield hvac.Client(url=f"http://127.0.0.1:{server.server_address[1]}", token="t")
    finally:
        server.shutdown()
        server.server_close()


async def test_wire_answers(wire_client: hvac.Client) -> None:
    kv = wire_client.secrets.kv.v2

    assert await list_or_empty(kv.list_secrets, path="full", mount_point="kv") == ["a", "b/"]
    assert await list_or_empty(kv.list_secrets, path="empty", mount_point="kv") == []
    for path, mount in (("app", "nope"), ("plain", "kv")):
        with pytest.raises(hvac.exceptions.InvalidPath, match="unknown, not empty"):
            await list_or_empty(kv.list_secrets, path=path, mount_point=mount)
    with pytest.raises(VaultListAnswerError):
        await list_or_empty(kv.list_secrets, path="broken", mount_point="kv")


# ---------------------------------------------------------------------------
# Every list op
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ListOp:
    name: str
    handler: Callable[[Operator, Any, dict[str, Any]], Awaitable[dict[str, Any]]]
    params: dict[str, Any]
    #: Make the fake raise *exc* on the LIST.
    fail: Callable[[_FakeClient, Exception], None]
    #: Make the fake answer the LIST with *payload*.
    answer: Callable[[_FakeClient, Any], None]


def _kv_fail(fake: _FakeClient, exc: Exception) -> None:
    fake.secrets.kv.v2.list_exc = exc


def _kv_answer(fake: _FakeClient, payload: Any) -> None:
    fake.secrets.kv.v2.list_secrets = lambda **_kw: payload  # type: ignore[method-assign]


_JWT_ROLES = "/v1/auth/jwt/role"

_LIST_OPS: list[_ListOp] = [
    _ListOp("kv.list", vault_kv_list, {"path": _KV_PATH}, _kv_fail, _kv_answer),
    _ListOp(
        "kv.list recursive",
        vault_kv_list,
        {"path": _KV_PATH, "recursive": True},
        _kv_fail,
        _kv_answer,
    ),
    _ListOp(
        "auth.jwt.role.list",
        vault_auth_jwt_role_list,
        {},
        lambda f, e: f.adapter.raise_on_list.__setitem__(_JWT_ROLES, e),
        lambda f, p: f.adapter.list_payloads.__setitem__(_JWT_ROLES, p),
    ),
    _ListOp(
        "token.role.list",
        vault_token_role_list,
        {},
        lambda f, e: setattr(f.auth.token, "raise_on_list_roles", e),
        lambda f, p: setattr(f.auth.token, "roles_payload", p),
    ),
    _ListOp(
        "token.list_accessors",
        vault_token_list_accessors,
        {},
        lambda f, e: setattr(f.auth.token, "raise_on_list_accessors", e),
        lambda f, p: setattr(f.auth.token, "accessors_payload", p),
    ),
    _ListOp(
        "identity.list",
        vault_identity_list,
        {},
        lambda f, e: setattr(f.secrets.identity, "raise_on_list_groups", e),
        lambda f, p: setattr(f.secrets.identity, "groups_payload", p),
    ),
    _ListOp(
        "identity.oidc.role.list",
        vault_identity_oidc_role_list,
        {},
        lambda f, e: setattr(f.secrets.identity, "raise_on_list_oidc_roles", e),
        lambda f, p: setattr(f.secrets.identity, "oidc_roles_payload", p),
    ),
    _ListOp(
        "identity.oidc.key.list",
        vault_identity_oidc_key_list,
        {},
        lambda f, e: setattr(f.secrets.identity, "raise_on_list_oidc_keys", e),
        lambda f, p: setattr(f.secrets.identity, "oidc_keys_payload", p),
    ),
]


@pytest.mark.parametrize("op", _LIST_OPS, ids=lambda op: op.name)
async def test_op_returns_the_names(op: _ListOp, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = install_fake_client(monkeypatch)
    op.answer(fake, {"data": {"keys": ["one", "two"]}})

    result = await op.handler(_operator(), None, op.params)

    assert result["keys"] == ["one", "two"]


@pytest.mark.parametrize("op", _LIST_OPS, ids=lambda op: op.name)
async def test_op_empty_list_is_empty(op: _ListOp, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = install_fake_client(monkeypatch)
    op.fail(fake, empty_list_404())

    result = await op.handler(_operator(), None, op.params)

    assert result["keys"] == []


@pytest.mark.parametrize("op", _LIST_OPS, ids=lambda op: op.name)
async def test_op_missing_mount_fails(op: _ListOp, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = install_fake_client(monkeypatch)
    op.fail(fake, missing_mount_404(f"nope/{_CANARY}"))

    with pytest.raises(hvac.exceptions.InvalidPath, match="unknown, not empty") as info:
        await op.handler(_operator(), None, op.params)
    _assert_holds_no_canary(info.value)


@pytest.mark.parametrize("op", _LIST_OPS, ids=lambda op: op.name)
@pytest.mark.parametrize(
    "payload",
    [None, {}, {"data": {}}, {"data": {"keys": _CANARY}}, {"data": {"keys": [{"v": _CANARY}]}}],
)
async def test_op_broken_answer_fails(
    op: _ListOp, payload: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = install_fake_client(monkeypatch)
    op.answer(fake, payload)

    with pytest.raises(VaultListAnswerError) as info:
        await op.handler(_operator(), None, op.params)
    _assert_holds_no_canary(info.value)


@pytest.mark.parametrize("op", _LIST_OPS, ids=lambda op: op.name)
@pytest.mark.parametrize(
    "exc",
    [
        hvac.exceptions.Forbidden("permission denied"),
        hvac.exceptions.InternalServerError("internal error"),
    ],
)
async def test_op_denied_or_down_fails(
    op: _ListOp, exc: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = install_fake_client(monkeypatch)
    op.fail(fake, exc)

    with pytest.raises(type(exc)):
        await op.handler(_operator(), None, op.params)
