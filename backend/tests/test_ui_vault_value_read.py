# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The Vault value read (``GET /ui/vault/read``): two answers outside the normal read.

* The published API description names the redirect (303) of a whole-page
  open, next to the 200.
* A request that is cancelled while the read runs writes one
  ``secret_value.web_console`` row: ``failed`` with the reason ``error``.

A client that drops the connection is another case, and it has no test
here: the server does not cancel the request, so the route runs to its
end and writes the row of its outcome. Only a real server with a real
connection shows that.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Final

import httpx
import pytest
from fastapi import FastAPI

from meho_backplane.auth.operator import TenantRole
from meho_backplane.ui.routes.vault import value_read as vault_value_read
from tests._secret_value_sign_in import secret_value_row_status_codes, sign_in_clock_stopped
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

#: The published API description, made from the routes by ``make snapshot-openapi``.
_PUBLISHED_API: Final[Path] = Path(__file__).resolve().parents[2] / "cli" / "api" / "openapi.json"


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
