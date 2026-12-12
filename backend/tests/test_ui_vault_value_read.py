# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The Vault value read (``GET /ui/vault/read``): the answers outside the normal read.

* The published API description names the redirect (303) of a whole-page
  open, next to the 200.
* A request that is cancelled while the read runs writes one
  ``secret_value.web_console`` row: ``failed`` with the reason ``error``.
* A client that drops the connection while the read runs is another case.
  The server does not cancel the request, so the route runs to its end
  and writes the row of its outcome. Only a real server with a real
  connection shows that, so this test starts one on the local machine.
* The upgrade row names the two audit reasons and the redirect as the
  code has them.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlencode

import httpx
import pytest
from fastapi import FastAPI
from uvicorn.protocols.http.auto import AutoHTTPProtocol

from meho_backplane.auth.operator import TenantRole
from meho_backplane.no_store import mark_answer_holds_secret
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.routes.secret_values.audit import REASONS
from meho_backplane.ui.routes.vault import value_read as vault_value_read
from tests._secret_value_sign_in import secret_value_row_status_codes, sign_in_clock_stopped
from tests.mcp_live_server import LiveServer, live_server
from tests.test_ui_vault import (
    _OP_OPERATOR,
    _TENANT_A,
    _bff_env,
    _build_app,
    _client_with_role,
    _secret_value_rows,
    _seed_tenant,
    _seed_vault_descriptor,
    _tenant_path,
)

# Two fixtures run for every test of this module (autouse): the env of the
# console, and the stopped sign-in clock.
__all__ = ["_bff_env", "sign_in_clock_stopped"]

_READ_ROUTE: Final[str] = "/ui/vault/read"

_REPO: Final[Path] = Path(__file__).resolve().parents[2]

#: The published API description, made from the routes by ``make snapshot-openapi``.
_PUBLISHED_API: Final[Path] = _REPO / "cli" / "api" / "openapi.json"

#: The upgrade row of the two audit reasons and the redirect.
_UPGRADE_ROW: Final[Path] = (
    _REPO / "docs/upgrade-rows/v0.50.0/secret-value-row-reasons-and-vault-read-redirect.md"
)


def _answers(description: dict[str, Any]) -> dict[str, Any]:
    answers: dict[str, Any] = description["paths"][_READ_ROUTE]["get"]["responses"]
    return answers


def test_the_published_api_description_names_the_redirect_of_a_whole_page_open() -> None:
    """The route answers 200 to htmx and 303 to a whole-page open; the file lists both."""
    published = _answers(json.loads(_PUBLISHED_API.read_text(encoding="utf-8")))
    from_the_route = _answers(_build_app().openapi())

    assert {"200", "303"} <= set(published)
    assert "Nothing ran" in published["303"]["description"]
    assert "Vault page" in published["303"]["description"]
    assert published["303"] == from_the_route["303"]


def _production_app() -> FastAPI:
    from meho_backplane.main import app

    return app


@pytest.mark.parametrize("production", [False, True], ids=["small-app", "production-app"])
def test_a_read_that_is_cancelled_in_the_route_writes_one_failed_row(
    monkeypatch: pytest.MonkeyPatch, production: bool
) -> None:
    """The request is cancelled while the read runs: one row, ``failed`` / ``error``.

    The read stands in for a slow one: it waits until the request is
    cancelled, so the test waits for nothing. No answer is built, so the row
    never says ``released``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
        app=_production_app() if production else None,
    )

    async def _cancel_during_the_read() -> None:
        reading = asyncio.Event()

        async def _read_that_waits(*args: Any, **kwargs: Any) -> dict[str, Any]:
            reading.set()
            await asyncio.Event().wait()
            raise AssertionError("the read went on after the cancel")

        monkeypatch.setattr(vault_value_read, "_dispatch", _read_that_waits)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=client.app),
            base_url="http://testserver",
            cookies=dict(client.cookies),
        ) as browser:
            request = asyncio.create_task(
                browser.get(
                    _READ_ROUTE,
                    params={"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")},
                    headers={"HX-Request": "true"},
                )
            )
            await asyncio.wait_for(reading.wait(), timeout=30)
            request.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request

    with mock:
        asyncio.run(_cancel_during_the_read())

    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("failed", "error")]
    assert rows[0]["op_id"] == "vault.kv.read"
    assert rows[0]["connector_id"] == "vault-1.x"
    assert secret_value_row_status_codes() == [500]


def _raw_read(server: LiveServer, session_cookie: str) -> bytes:
    """The bytes of one read from the Vault page, for a connection the test closes by itself."""
    query = urlencode({"mount": "secret", "path": _tenant_path(_TENANT_A, "app/db")})
    return (
        f"GET {_READ_ROUTE}?{query} HTTP/1.1\r\n"
        f"Host: {server.base_url.removeprefix('http://')}\r\n"
        "HX-Request: true\r\n"
        f"Cookie: {SESSION_COOKIE_NAME}={session_cookie}\r\n\r\n"
    ).encode()


def test_a_read_whose_client_drops_the_connection_writes_the_row_of_its_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The client closes its connection while the read runs: the route runs to its end.

    A real local server and a real connection. The read waits until the
    server has seen the close, and then returns a value. The one row is the
    row of that outcome: ``released``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_vault_descriptor()
    client, mock = _client_with_role(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
        second_sign_in_age=200,
        app=_production_app(),
    )
    session_cookie = str(client.cookies.get(SESSION_COOKIE_NAME))

    async def _drop_during_the_read() -> None:
        reading, server_saw_the_close = asyncio.Event(), asyncio.Event()
        go_on, route_ended = asyncio.Event(), asyncio.Event()

        async def _read_that_waits(*args: Any, **kwargs: Any) -> dict[str, Any]:
            reading.set()
            await go_on.wait()
            mark_answer_holds_secret()
            return {"status": "ok", "op_id": "vault.kv.read", "result": {"data": {"key": "v"}}}

        render_read = vault_value_read._render_read

        async def _render_read(*args: Any) -> Any:
            try:
                return await render_read(*args)
            finally:
                route_ended.set()

        connection_lost = AutoHTTPProtocol.connection_lost

        def _connection_lost(protocol: Any, exc: Exception | None) -> None:
            connection_lost(protocol, exc)
            server_saw_the_close.set()

        monkeypatch.setattr(vault_value_read, "_dispatch", _read_that_waits)
        monkeypatch.setattr(vault_value_read, "_render_read", _render_read)
        monkeypatch.setattr(AutoHTTPProtocol, "connection_lost", _connection_lost)
        async with live_server(lifespan=False) as server:
            port = int(server.base_url.rsplit(":", 1)[1])
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(_raw_read(server, session_cookie))
            await writer.drain()
            await asyncio.wait_for(reading.wait(), timeout=30)
            writer.close()
            await asyncio.wait_for(server_saw_the_close.wait(), timeout=30)
            assert not route_ended.is_set()
            go_on.set()
            await asyncio.wait_for(route_ended.wait(), timeout=30)

    with mock:
        asyncio.run(_drop_during_the_read())

    rows = _secret_value_rows()
    assert [(row["outcome"], row["reason"]) for row in rows] == [("released", None)]
    assert rows[0]["op_id"] == "vault.kv.read"
    assert secret_value_row_status_codes() == [200]


def test_the_upgrade_row_names_the_two_reasons_and_the_redirect_as_the_code_has_them() -> None:
    """The row file says what the code does: each reason with its outcome, and the redirect."""
    row = _UPGRADE_ROW.read_text(encoding="utf-8")

    for reason, outcome in (("no_connector", "failed"), ("request_refused", "refused")):
        assert REASONS[reason][0] == outcome
        assert f"`{reason}` (with `outcome` `{outcome}`)" in row
    assert "303" in _answers(_build_app().openapi())
    assert f"a redirect (`303`) to `{vault_value_read._PAGE}`" in row
