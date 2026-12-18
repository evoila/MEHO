# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Connector code's own headers versus the headers a caller chose.

A typed connector passes its session token or ``Accept`` version as
``extra_headers``, and that value may replace one ``auth_headers`` set.
The ``in: header`` parameters of an imported operation travel as
:class:`CallHeaders` and may never replace a sign-in, session or reserved
header (#8305).
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

import httpx
import pytest
import respx

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.call_headers import CallHeaders, request_headers
from meho_backplane.operations._branches import dispatch_ingested
from tests.test_connectors_http_adapter import (
    _ConcreteHttpConnector,
    _header_descriptor,
    _make_operator,
    _make_target,
)

_BASE = "https://vcenter.example.com"
_FORGED = "made-up-forged-session-91c2"


class _SessionHttpConnector(_ConcreteHttpConnector):
    """Signs in with a session header and asks for one ``Accept`` version."""

    async def auth_headers(self, target: Any, operator: Operator) -> dict[str, str]:
        return {
            "X-Session-Token": f"session-{operator.raw_jwt}",
            "Accept": "application/json",
        }


class _ForwardingHttpConnector(_SessionHttpConnector):
    """Overrides both seams and passes ``extra_headers`` on, like a pack connector."""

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
        return await super()._request_json(
            target,
            method,
            path,
            operator=operator,
            params=params,
            json=json,
            extra_headers=extra_headers,
        )

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: Any = httpx.USE_CLIENT_DEFAULT,
    ) -> dict[str, Any]:
        return await super()._post_json(
            target,
            path,
            operator=operator,
            verb=verb,
            params=params,
            json=json,
            data=data,
            extra_headers=extra_headers,
            timeout=timeout,
        )


def _operator_b() -> Operator:
    return Operator(
        sub="operator-b",
        name=None,
        email=None,
        raw_jwt="tok-b",
        tenant_id=UUID(int=2),
        tenant_role=TenantRole.OPERATOR,
    )


def _target_b() -> Any:
    return _make_target(
        target_id="22222222-2222-2222-2222-222222222222",
        tenant_id="00000000-0000-0000-0000-000000000002",
    )


# ---------------------------------------------------------------------------
# request_headers
# ---------------------------------------------------------------------------


def test_connector_extra_header_replaces_the_header_auth_headers_set() -> None:
    """A plain mapping is connector code's own; its value wins on a clash, in any case."""
    merged = request_headers(
        {"X-Session-Token": "old", "Accept": "application/json", "User-Agent": "meho"},
        {"x-session-token": "new", " ACCEPT ": "application/vnd.v2+json"},
    )
    assert merged == {
        "User-Agent": "meho",
        "x-session-token": "new",
        " ACCEPT ": "application/vnd.v2+json",
    }


@pytest.mark.parametrize(
    "derive",
    [
        lambda h: h.copy(),
        lambda h: h | {"X-Trace": "t"},
        lambda h: {"X-Trace": "t"} | h,
    ],
    ids=["copy", "or", "ror"],
)
def test_copied_or_extended_call_headers_are_still_checked(derive: Any) -> None:
    """An override that copies or extends the caller's headers keeps the check."""
    derived = derive(CallHeaders({"Accept": _FORGED}))
    assert isinstance(derived, CallHeaders)
    with pytest.raises(ValueError, match="may not be set by a call"):
        request_headers({"Accept": "application/json"}, derived)


def test_call_headers_or_with_a_non_mapping_is_a_type_error() -> None:
    """``|`` with a value that is not a mapping fails, as it does for ``dict``."""
    with pytest.raises(TypeError):
        CallHeaders({"X-A": "a"}) | [("X-B", "b")]  # type: ignore[operator]


@pytest.mark.parametrize("extra", [None, {}, CallHeaders()])
def test_no_extra_headers_send_only_the_connector_headers(extra: Any) -> None:
    """``None``, an empty dict and empty call headers all keep the connector's headers."""
    assert request_headers({"Authorization": "Bearer t"}, extra) == {"Authorization": "Bearer t"}


@pytest.mark.parametrize("name", ["X-Session-Token", "x-session-token", " ACCEPT ", "Cookie"])
def test_call_header_that_clashes_or_is_reserved_is_refused(name: str) -> None:
    """A caller's header may not replace a connector header or a reserved one."""
    with pytest.raises(ValueError, match="may not be set by a call") as exc_info:
        request_headers(
            {"X-Session-Token": "s", "Accept": "application/json"},
            CallHeaders({name: _FORGED}),
        )
    assert _FORGED not in str(exc_info.value)


# ---------------------------------------------------------------------------
# The transport seams
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_typed_connector_session_and_accept_headers_reach_the_wire() -> None:
    """The live regression: a typed connector's own headers replace the auth ones.

    Before this fix, ``_request_json`` / ``_post_json`` refused them as a
    clash and no request went out.
    """
    conn = _SessionHttpConnector()
    async with respx.mock(base_url=_BASE) as mock:
        get_route = mock.get("/api/items").respond(200, json={"ok": True})
        post_route = mock.post("/api/items").respond(200, json={"ok": True})
        await conn._request_json(
            _make_target(),
            "GET",
            "/api/items",
            operator=_make_operator("tok"),
            extra_headers={"accept": "application/vnd.v2+json"},
        )
        await conn._post_json(
            _make_target(),
            "/api/items",
            operator=_make_operator("tok"),
            json={},
            extra_headers={"x-session-token": "renewed-session"},
        )
    get_sent = get_route.calls.last.request.headers
    assert get_sent.get_list("accept") == ["application/vnd.v2+json"]
    assert get_sent.get_list("x-session-token") == ["session-tok"]
    post_sent = post_route.calls.last.request.headers
    assert post_sent.get_list("x-session-token") == ["renewed-session"]
    assert post_sent.get_list("accept") == ["application/json"]
    await conn.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("connector_cls", [_SessionHttpConnector, _ForwardingHttpConnector])
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("name", ["X-Session-Token", "accept", "Authorization"])
async def test_imported_op_header_cannot_replace_a_session_header(
    connector_cls: type[_SessionHttpConnector], method: str, name: str
) -> None:
    """An imported op's header param is still refused, also through an override.

    An override that passes ``extra_headers`` on keeps the
    :class:`CallHeaders` type, so the check still runs. Nothing is sent and
    the error never holds the value.
    """
    conn = connector_cls()
    async with respx.mock(base_url=_BASE, assert_all_called=False) as mock:
        route = mock.route(path="/api/items").respond(200, json={})
        with pytest.raises(ValueError, match="may not be set by a call") as exc_info:
            await dispatch_ingested(
                connector=conn,
                descriptor=_header_descriptor(method, [name]),
                operator=_make_operator("tok"),
                target=_make_target(),
                params={name: _FORGED},
            )
    assert not route.called
    assert _FORGED not in str(exc_info.value)
    await conn.aclose()


@pytest.mark.asyncio
async def test_imported_op_ordinary_header_goes_out_with_the_session() -> None:
    """A header param the connector does not set reaches the wire next to the session."""
    conn = _ForwardingHttpConnector()
    async with respx.mock(base_url=_BASE) as mock:
        route = mock.post("/api/items").respond(200, json={})
        await dispatch_ingested(
            connector=conn,
            descriptor=_header_descriptor("POST", ["X-Request-Id"]),
            operator=_make_operator("tok"),
            target=_make_target(),
            params={"X-Request-Id": "r-1"},
        )
    sent = route.calls.last.request.headers
    assert sent["x-request-id"] == "r-1"
    assert sent["x-session-token"] == "session-tok"
    await conn.aclose()


@pytest.mark.asyncio
async def test_second_tenant_cannot_send_the_first_tenant_session_as_a_header() -> None:
    """Tenant B cannot forge tenant A's session through a header param.

    Each tenant's typed call keeps its own session; the forged call sends
    nothing.
    """
    conn = _SessionHttpConnector()
    async with respx.mock(base_url=_BASE) as mock:
        route = mock.get("/api/items").respond(200, json={})
        with pytest.raises(ValueError, match="may not be set by a call"):
            await dispatch_ingested(
                connector=conn,
                descriptor=_header_descriptor("GET", ["X-Session-Token"]),
                operator=_operator_b(),
                target=_target_b(),
                params={"X-Session-Token": "session-tok-a"},
            )
        assert not route.called
        for operator, target in (
            (_make_operator("tok-a"), _make_target()),
            (_operator_b(), _target_b()),
        ):
            await conn._request_json(
                target,
                "GET",
                "/api/items",
                operator=operator,
                extra_headers={"Accept": "application/vnd.v2+json"},
            )
    assert [call.request.headers["x-session-token"] for call in route.calls] == [
        "session-tok-a",
        "session-tok-b",
    ]
    await conn.aclose()
