# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Keycloak: no Vault secret in a token error, a bounded ``max``, a byte cap on answers.

* The admin token request sends the client secret (or a password). When
  Keycloak, or a proxy in front of it, repeats that value in
  ``error_description``, as is or encoded, the description is left out of
  the error. The ``error`` code stays. A description without the secret
  stays too.
* The ``max`` of the four list ops is a whole number from 1 to 1000. The
  schema refuses anything else, and the handler refuses it on a direct call
  before any request goes out.
* A transport error is named by its type only, without its text and
  not chained: its text can quote server bytes in any encoding.
* The four list ops read page by page up to ``max`` (or 1000) and say in
  ``complete`` whether more rows are left. A page that is not a JSON array,
  or that fails, raises.
* A list answer over the response byte cap is refused, not read.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import respx

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.secret_echo import mentions_secret
from meho_backplane.connectors.adapters.http import ResponseTooLargeError
from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.connectors.keycloak.connector import KeycloakAdminTokenError
from meho_backplane.connectors.keycloak.ops_read import (
    LIST_MAX_LIMIT,
    READ_OPS,
    keycloak_client_list,
    keycloak_group_list,
    keycloak_group_member_list,
    keycloak_user_list,
)
from meho_backplane.connectors.keycloak.session import (
    KeycloakAdminCredentials,
    KeycloakClientCredentials,
    KeycloakPasswordCredentials,
    KeycloakTargetLike,
)
from meho_backplane.connectors.schemas import AuthModel
from meho_backplane.operations._validate import validate_params
from tests._secret_echo_forms import echo_forms

_SECRET = "made-up-Secret 7&q/9=x+é*'\"-must-not-leak"
_ADMIN_TOKEN = "kc-admin-token-bounds"
_TOKEN_PATH = "/realms/master/protocol/openid-connect/token"
_GROUP_ID = "0b5f3e4c-1d2a-4b6c-8e9f-0a1b2c3d4e5f"


@dataclass
class _StubTarget:
    name: str
    host: str
    port: int | None = 443
    secret_ref: str | None = "example-site/keycloak/admin"
    auth_model: str | None = AuthModel.SHARED_SERVICE_ACCOUNT.value
    extras: dict[str, Any] = field(default_factory=lambda: {"managed_realm": "example"})
    tls_server_name: str | None = None
    id: UUID = field(default_factory=uuid4)
    tenant_id: UUID = field(default_factory=lambda: UUID(int=0))


def _target(host: str = "keycloak-a.test.invalid", tenant: int = 0) -> _StubTarget:
    return _StubTarget(name="keycloak-a", host=host, tenant_id=UUID(int=tenant))


def _operator() -> Operator:
    return Operator(
        sub="test-operator",
        name=None,
        email=None,
        raw_jwt="operator-jwt",
        tenant_id=UUID(int=0),
        tenant_role=TenantRole.OPERATOR,
    )


def _connector(creds: KeycloakAdminCredentials) -> KeycloakConnector:
    async def _load(_t: KeycloakTargetLike, _o: Operator) -> KeycloakAdminCredentials:
        return creds

    return KeycloakConnector(credentials_loader=_load)


_CLIENT_CREDS = KeycloakClientCredentials(client_id="meho-admin", client_secret=_SECRET)
_PASSWORD_CREDS = KeycloakPasswordCredentials(
    client_id="admin-cli", username="admin", password=_SECRET
)


async def _token_error(
    creds: KeycloakAdminCredentials, body: dict[str, Any], *, target: _StubTarget | None = None
) -> str:
    target = target or _target()
    connector = _connector(creds)
    try:
        async with respx.mock(base_url=f"https://{target.host}") as mock:
            mock.post(_TOKEN_PATH).respond(401, json=body)
            with pytest.raises(KeycloakAdminTokenError) as excinfo:
                await connector.auth_headers(target, operator=_operator())
    finally:
        await connector.aclose()
    return str(excinfo.value)


# ---------------------------------------------------------------------------
# The admin token error never repeats the secret
# ---------------------------------------------------------------------------

_ECHO_FORMS = echo_forms(_SECRET)


@pytest.mark.parametrize("form", list(_ECHO_FORMS), ids=list(_ECHO_FORMS))
def test_mentions_secret_finds_every_encoded_copy(form: str) -> None:
    assert mentions_secret([f"refused: {_ECHO_FORMS[form]} (end)"], _SECRET)


@pytest.mark.parametrize(
    "text", ["", "Invalid client credentials", "made-up-Secret 7", "%zz &#; &bogus;"]
)
def test_mentions_secret_leaves_other_text_alone(text: str) -> None:
    assert not mentions_secret([text], _SECRET)


def test_mentions_secret_with_an_empty_secret_matches_nothing() -> None:
    assert not mentions_secret(["anything at all"], "")


@pytest.mark.parametrize("creds", [_CLIENT_CREDS, _PASSWORD_CREDS], ids=["client", "password"])
@pytest.mark.parametrize("form", list(_ECHO_FORMS), ids=list(_ECHO_FORMS))
async def test_token_error_leaves_out_a_description_that_repeats_the_secret(
    creds: KeycloakAdminCredentials, form: str
) -> None:
    echoed = _ECHO_FORMS[form]
    message = await _token_error(
        creds, {"error": "invalid_client", "error_description": f"bad secret {echoed}"}
    )
    assert "returned HTTP 401" in message
    assert "error='invalid_client'" in message
    assert "error_description" not in message
    for value in _ECHO_FORMS.values():
        assert value not in message


async def test_token_error_drops_a_secret_cut_at_the_length_limit() -> None:
    """A secret that starts right before the 200-character cut is dropped, not half kept."""
    description = "x" * 190 + _SECRET
    message = await _token_error(
        _CLIENT_CREDS, {"error": "invalid_client", "error_description": description}
    )
    assert "error_description" not in message
    assert _SECRET[:10] not in message


async def test_token_error_keeps_a_description_without_the_secret() -> None:
    message = await _token_error(
        _CLIENT_CREDS,
        {"error": "unauthorized_client", "error_description": "Invalid client credentials"},
    )
    assert "error_description='Invalid client credentials'" in message


async def test_token_error_with_an_empty_secret_keeps_the_description() -> None:
    """An empty secret matches nothing; the description is not mangled."""
    creds = KeycloakClientCredentials(client_id="meho-admin", client_secret="")
    message = await _token_error(
        creds, {"error": "invalid_client", "error_description": "Invalid client credentials"}
    )
    assert "error_description='Invalid client credentials'" in message


async def test_token_error_checks_the_secret_of_its_own_tenant() -> None:
    """Two same-name targets in two tenants share one connector; each checks its own secret."""
    other_secret = "made-up-other-tenant-secret-42"
    by_tenant = {
        UUID(int=1): _CLIENT_CREDS,
        UUID(int=2): KeycloakClientCredentials(client_id="meho-admin", client_secret=other_secret),
    }

    async def _load(target: KeycloakTargetLike, _o: Operator) -> KeycloakAdminCredentials:
        return by_tenant[target.tenant_id]  # type: ignore[attr-defined]

    connector = KeycloakConnector(credentials_loader=_load)
    messages = []
    try:
        for tenant, secret in ((1, _SECRET), (2, other_secret)):
            async with respx.mock(base_url="https://keycloak-a.test.invalid") as mock:
                mock.post(_TOKEN_PATH).respond(
                    401, json={"error": "invalid_client", "error_description": f"bad {secret}"}
                )
                with pytest.raises(KeycloakAdminTokenError) as excinfo:
                    await connector.auth_headers(_target(tenant=tenant), operator=_operator())
            messages.append(str(excinfo.value))
    finally:
        await connector.aclose()
    assert all("error_description" not in message for message in messages)
    assert _SECRET not in messages[0]
    assert other_secret not in messages[1]


async def _token_failure(answer: Any) -> KeycloakAdminTokenError:
    connector = _connector(_CLIENT_CREDS)
    try:
        async with respx.mock(base_url="https://keycloak-a.test.invalid") as mock:
            route = mock.post(_TOKEN_PATH)
            if isinstance(answer, Exception):
                route.mock(side_effect=answer)
            else:
                route.respond(**answer)
            with pytest.raises(KeycloakAdminTokenError) as excinfo:
                await connector.auth_headers(_target(), operator=_operator())
    finally:
        await connector.aclose()
    return excinfo.value


@pytest.mark.parametrize(
    "error",
    [
        httpx.RemoteProtocolError("peer closed connection"),
        httpx.RemoteProtocolError(f"illegal header line: {_SECRET}"),
        # h11 quotes the bad bytes as a bytes repr, so a non-ASCII letter
        # shows as \\xc3\\xa9 and no text check would find the secret.
        httpx.RemoteProtocolError(f"illegal header line: {_SECRET.encode()!r}"),
        httpx.ConnectError("connection refused"),
    ],
    ids=["no secret", "secret as is", "secret as bytes", "connect error"],
)
async def test_transport_error_is_named_by_type_only(error: httpx.HTTPError) -> None:
    raised = await _token_failure(error)
    assert str(raised).endswith(f"failed: {type(error).__name__}")
    assert raised.__cause__ is None
    assert raised.__suppress_context__


async def test_token_error_with_a_body_that_is_not_utf8() -> None:
    error = await _token_failure(
        {
            "status_code": 401,
            "content": b"\xff\xfe" + _SECRET.encode("latin-1", "replace"),
            "headers": {"content-type": "application/json"},
        }
    )
    assert "returned HTTP 401" in str(error)
    assert _SECRET not in str(error)


async def test_token_answer_that_is_not_json_is_an_error() -> None:
    error = await _token_failure(
        {
            "status_code": 200,
            "content": f"{{not json {_SECRET}".encode(),
            "headers": {"content-type": "application/json"},
        }
    )
    assert "failed: JSONDecodeError" in str(error)
    assert _SECRET not in str(error)


async def test_token_answer_over_the_byte_cap_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("meho_backplane.connectors.adapters.http._MAX_RESPONSE_BYTES", 64)
    connector = _connector(_CLIENT_CREDS)
    try:
        async with respx.mock(base_url="https://keycloak-a.test.invalid") as mock:
            mock.post(_TOKEN_PATH).respond(200, json={"access_token": "t" * 500})
            with pytest.raises(KeycloakAdminTokenError, match="ResponseTooLargeError"):
                await connector.auth_headers(_target(), operator=_operator())
    finally:
        await connector.aclose()


# ---------------------------------------------------------------------------
# The ``max`` of the list ops
# ---------------------------------------------------------------------------

_LIST_OPS = {
    "keycloak.client.list": (keycloak_client_list, {}, "/admin/realms/example/clients"),
    "keycloak.user.list": (keycloak_user_list, {}, "/admin/realms/example/users"),
    "keycloak.group.list": (keycloak_group_list, {}, "/admin/realms/example/groups"),
    "keycloak.group.member.list": (
        keycloak_group_member_list,
        {"id": _GROUP_ID},
        f"/admin/realms/example/groups/{_GROUP_ID}/members",
    ),
}


def _schema_of(op_id: str) -> dict[str, Any]:
    return next(op.parameter_schema for op in READ_OPS if op.op_id == op_id)


@pytest.mark.parametrize("op_id", list(_LIST_OPS))
@pytest.mark.parametrize("bad", [0, -1, LIST_MAX_LIMIT + 1, 10**9, True, "50", 2.5, None])
def test_schema_refuses_a_max_out_of_range(op_id: str, bad: Any) -> None:
    params = {**_LIST_OPS[op_id][1], "max": bad}
    assert validate_params(_schema_of(op_id), params)


@pytest.mark.parametrize("op_id", list(_LIST_OPS))
@pytest.mark.parametrize("good", [1, 100, LIST_MAX_LIMIT])
def test_schema_accepts_a_max_in_range(op_id: str, good: int) -> None:
    assert validate_params(_schema_of(op_id), {**_LIST_OPS[op_id][1], "max": good}) == []


@pytest.fixture
def connector() -> Iterator[KeycloakConnector]:
    yield _connector(_CLIENT_CREDS)


def _mount_realm(mock: respx.MockRouter) -> None:
    mock.post(_TOKEN_PATH).respond(200, json={"access_token": _ADMIN_TOKEN, "expires_in": 300})
    mock.get("/admin/realms/example").respond(200, json={"realm": "example"})


@pytest.mark.parametrize("op_id", list(_LIST_OPS))
@pytest.mark.parametrize("bad", [0, -1, LIST_MAX_LIMIT + 1, True, "50"])
async def test_handler_refuses_a_bad_max_before_any_request(
    connector: KeycloakConnector, op_id: str, bad: Any
) -> None:
    handler, base, path = _LIST_OPS[op_id]
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        list_route = mock.get(path).respond(200, json=[])
        with pytest.raises(ValueError, match="max must be a whole number from 1 to 1000"):
            await handler(connector, _operator(), _target(), {**base, "max": bad})
        assert not list_route.called
    await connector.aclose()


@pytest.mark.parametrize("op_id", list(_LIST_OPS))
async def test_handler_asks_one_row_past_max(connector: KeycloakConnector, op_id: str) -> None:
    """``max`` 25 asks for 26 rows: 25 or fewer back means the list is complete."""
    handler, base, path = _LIST_OPS[op_id]
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        list_route = mock.get(path).respond(200, json=[{"id": "a"}])
        result = await handler(connector, _operator(), _target(), {**base, "max": 25})
        params = list_route.calls.last.request.url.params
        assert (params["first"], params["max"]) == ("0", "26")
        assert result == {"rows": [{"id": "a"}], "total": 1, "complete": True}
        await handler(connector, _operator(), _target(), dict(base))
        params = list_route.calls.last.request.url.params
        assert (params["first"], params["max"]) == ("0", "100")
    await connector.aclose()


def _pages(total: int, *, fail_from: int | None = None) -> Any:
    """A list endpoint with *total* rows that honours ``first`` and ``max``."""

    def _answer(request: httpx.Request) -> httpx.Response:
        first = int(request.url.params["first"])
        size = int(request.url.params["max"])
        if fail_from is not None and first >= fail_from:
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(
            200, json=[{"id": str(n)} for n in range(first, min(first + size, total))]
        )

    return _answer


@pytest.mark.parametrize("op_id", list(_LIST_OPS))
async def test_handler_reads_every_page(connector: KeycloakConnector, op_id: str) -> None:
    handler, base, path = _LIST_OPS[op_id]
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        list_route = mock.get(path).mock(side_effect=_pages(230))
        result = await handler(connector, _operator(), _target(), dict(base))
    await connector.aclose()
    assert result["total"] == 230
    assert result["complete"] is True
    assert [row["id"] for row in result["rows"]] == [str(n) for n in range(230)]
    firsts = [call.request.url.params["first"] for call in list_route.calls]
    assert firsts == ["0", "100", "200"]


async def test_handler_says_not_complete_when_more_rows_are_left(
    connector: KeycloakConnector,
) -> None:
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        mock.get("/admin/realms/example/users").mock(side_effect=_pages(150))
        result = await keycloak_user_list(connector, _operator(), _target(), {"max": 120})
    await connector.aclose()
    assert (result["total"], result["complete"]) == (120, False)


async def test_handler_with_exactly_max_rows_is_complete(connector: KeycloakConnector) -> None:
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        mock.get("/admin/realms/example/users").mock(side_effect=_pages(120))
        result = await keycloak_user_list(connector, _operator(), _target(), {"max": 120})
    await connector.aclose()
    assert (result["total"], result["complete"]) == (120, True)


async def test_handler_stops_at_the_limit_when_keycloak_ignores_paging(
    connector: KeycloakConnector,
) -> None:
    """A server that sends the same full page each time is read up to 1000 rows, not complete."""
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        route = mock.get("/admin/realms/example/users").respond(
            200, json=[{"id": str(n)} for n in range(100)]
        )
        result = await keycloak_user_list(connector, _operator(), _target(), {})
    await connector.aclose()
    assert (result["total"], result["complete"]) == (LIST_MAX_LIMIT, False)
    assert route.call_count == 11


@pytest.mark.parametrize("op_id", list(_LIST_OPS))
async def test_handler_fails_when_a_later_page_fails(
    connector: KeycloakConnector, op_id: str
) -> None:
    handler, base, path = _LIST_OPS[op_id]
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        mock.get(path).mock(side_effect=_pages(300, fail_from=100))
        with pytest.raises(httpx.HTTPStatusError):
            await handler(connector, _operator(), _target(), dict(base))
    await connector.aclose()


@pytest.mark.parametrize("op_id", list(_LIST_OPS))
@pytest.mark.parametrize("body", [b'{"error": "unknown_error"}', b"null", b'"rows"', b"0", b""])
async def test_handler_fails_on_an_answer_that_is_not_a_list(
    connector: KeycloakConnector, op_id: str, body: bytes
) -> None:
    handler, base, path = _LIST_OPS[op_id]
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        mock.get(path).respond(200, content=body, headers={"content-type": "application/json"})
        with pytest.raises(ValueError):
            await handler(connector, _operator(), _target(), dict(base))
    await connector.aclose()


async def test_list_answer_over_the_byte_cap_is_refused(
    connector: KeycloakConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with respx.mock(
        base_url="https://keycloak-a.test.invalid", assert_all_called=False
    ) as mock:
        _mount_realm(mock)
        mock.get("/admin/realms/example/users").respond(
            200, json=[{"id": str(n), "username": "u" * 50} for n in range(50)]
        )
        monkeypatch.setattr("meho_backplane.connectors.adapters.http._MAX_RESPONSE_BYTES", 512)
        with pytest.raises(ResponseTooLargeError):
            await keycloak_user_list(connector, _operator(), _target(), {"max": 50})
    await connector.aclose()
