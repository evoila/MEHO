# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Fuzz every API route of the in-process app (nightly only).

Schemathesis reads the app's OpenAPI document and sends made-up requests to
each route: odd paths, query values, headers and bodies. The requests carry
no sign-in, so they test what every caller can reach: routing, the body size
limit, the CSRF and session checks, the sign-in check and the request
parsing in front of each route. A 500 fails the run (``no_server_crash``),
and so does an error the app does not handle: the in-process client raises
it. Every other status, also a deliberate 503, is an answer.

Nightly only: Schemathesis is in the ``fuzz`` dependency group, which the
pull request run does not install. The file name has no ``test_`` prefix, so
the unit sweep does not collect it; pytest collects a file that is named on
the command line::

    uv sync --locked --group fuzz
    uv run pytest tests/fuzz/api_fuzz.py

The app runs without its lifespan (``without_lifespan``): no background
loops and no model download. It uses the per-test SQLite database of
``tests/conftest.py``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest
import schemathesis
from fastapi import FastAPI, HTTPException
from hypothesis import HealthCheck, given, settings
from schemathesis.core.result import Ok

from meho_backplane.settings import get_settings

FUZZ_OPENAPI_PATH = "/__fuzz__/openapi.json"

Asgi = Callable[..., Any]


@schemathesis.check
def no_server_crash(ctx: Any, response: Any, case: Any) -> None:
    """Fail on a 500: the app had no answer for this request."""
    if response.status_code == 500:
        raise AssertionError(f"500 from {case.method} {case.path}: {response.text[:300]}")


def without_lifespan(app: FastAPI) -> Asgi:
    """Wrap *app*: skip its lifespan, and serve its OpenAPI document.

    A real install may switch the document off (``openapi_url=None``), so
    the wrapper serves it on its own path.
    """

    async def wrapper(scope: dict[str, Any], receive: Asgi, send: Asgi) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                else:
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] == "http" and scope["path"] == FUZZ_OPENAPI_PATH:
            body = json.dumps(app.openapi()).encode()
            headers = [(b"content-type", b"application/json")]
            await send({"type": "http.response.start", "status": 200, "headers": headers})
            await send({"type": "http.response.body", "body": body})
            return
        await app(scope, receive, send)

    return wrapper


@pytest.fixture
def api_schema(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    from meho_backplane.main import app

    yield schemathesis.openapi.from_asgi(FUZZ_OPENAPI_PATH, without_lifespan(app))
    get_settings.cache_clear()


schema = schemathesis.pytest.from_fixture("api_schema")


@schema.parametrize()
@settings(max_examples=20, deadline=None, suppress_health_check=list(HealthCheck))
def test_api_route_never_crashes(case: Any) -> None:
    case.call_and_validate(checks=[no_server_crash])


# --- The check catches a planted bug ------------------------------------------


def _app_with_bug() -> FastAPI:
    app = FastAPI(openapi_url=None)

    @app.get("/ports/{port}")
    def read_port(port: str) -> dict[str, int]:
        # The planted bug: a port that is not a number is a crash, not a 422.
        return {"port": int(port)}

    @app.get("/answers-500")
    def answers_500() -> None:
        # The app answers 500 itself; the client raises nothing.
        raise HTTPException(status_code=500, detail="planted")

    @app.get("/healthy")
    def healthy() -> dict[str, str]:
        return {"status": "ok"}

    return app


def _run_api_check(app: FastAPI, path: str) -> None:
    api = schemathesis.openapi.from_asgi(FUZZ_OPENAPI_PATH, without_lifespan(app))
    for result in api.include(path=path).get_all_operations():
        assert isinstance(result, Ok)

        @settings(max_examples=50, database=None, derandomize=True)
        @given(case=result.ok().as_strategy())
        def fuzz(case: Any) -> None:
            case.call_and_validate(checks=[no_server_crash])

        fuzz()


def test_api_check_catches_an_error_the_app_does_not_handle() -> None:
    with pytest.raises(ValueError, match="invalid literal for int"):
        _run_api_check(_app_with_bug(), "/ports/{port}")


def test_api_check_catches_a_500_answer() -> None:
    with pytest.raises(Exception, match="500 from GET /answers-500"):
        _run_api_check(_app_with_bug(), "/answers-500")


def test_api_check_passes_a_route_without_the_bug() -> None:
    _run_api_check(_app_with_bug(), "/healthy")


def test_api_wrapper_skips_the_lifespan() -> None:
    started: list[str] = []

    def lifespan(_app: FastAPI) -> Any:
        started.append("started")
        raise AssertionError("the lifespan must not run")

    app = FastAPI(openapi_url=None, lifespan=lifespan)
    api = schemathesis.openapi.from_asgi(FUZZ_OPENAPI_PATH, without_lifespan(app))
    assert api.raw_schema["openapi"].startswith("3.")
    assert started == []
