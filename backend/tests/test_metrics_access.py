# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the ``/metrics`` + ``/ready`` bearer-token guard.

Covers :mod:`meho_backplane.metrics_access` and its wiring onto the two
exposition endpoints:

* **Closed by default** — with ``METRICS_AUTH_TOKEN`` unset, ``/metrics``
  answers 401 and ``/ready`` leaves out ``features`` for every caller.
* **Explicit opt-in** — with no token and ``METRICS_ALLOW_UNAUTHENTICATED``
  on, both are open; the opt-in is ignored once a token is set.
* **``/metrics`` guard** — with the token set, ``/metrics`` refuses a
  missing / malformed / mismatched bearer with 401 and admits the correct one.
* **``/ready`` split** — with the token set, ``/ready`` never answers 401.
  Without a valid bearer it returns the verdict (``status`` + ``checks``) and
  leaves out ``features``, so a header-less kubelet readiness probe keeps
  working. With the correct bearer it returns the full body.
* **Liveness stays open** — ``/healthz`` is never guarded, so a bearer-less
  liveness path always exists even when the guard is on.

Drives the production ``meho_backplane.main:app`` (plain ``TestClient`` — no
lifespan, so no readiness probes are registered; a guarded-and-authed
``/ready`` therefore renders its own verdict, which is what we assert around,
never the exact 200/503).
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from structlog.testing import capture_logs

from meho_backplane import metrics_access
from meho_backplane.health import ProbeResult, clear_probes, register_probe
from meho_backplane.main import app
from meho_backplane.settings import get_settings

_TOKEN = "s3cr3t-scrape-token"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin the minimal Settings env; the token and the opt-in start unset."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.delenv("METRICS_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("METRICS_ALLOW_UNAUTHENTICATED", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client() -> Iterator[TestClient]:
    yield TestClient(app)


def _set_token(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("METRICS_AUTH_TOKEN", value)
    get_settings.cache_clear()


def _allow_unauthenticated(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("METRICS_ALLOW_UNAUTHENTICATED", value)
    get_settings.cache_clear()


_ANY_HEADERS = [
    {},
    {"Authorization": "Bearer"},
    {"Authorization": "Bearer "},
    {"Authorization": "Bearer some-guess"},
    {"Authorization": "Basic dXNlcjpwYXNz"},
]
_ANY_HEADER_IDS = ["no-header", "empty-bearer", "blank-bearer", "guessed-bearer", "basic"]


# ---------------------------------------------------------------------------
# No token: closed for every caller unless the opt-in is on
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("headers", _ANY_HEADERS, ids=_ANY_HEADER_IDS)
def test_metrics_refused_without_token_by_default(
    client: TestClient, headers: dict[str, str]
) -> None:
    resp = client.get("/metrics", headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "metrics_auth_required"
    assert resp.headers.get("www-authenticate") == "Bearer"
    assert "http_requests_total" not in resp.text


@pytest.mark.parametrize("headers", _ANY_HEADERS, ids=_ANY_HEADER_IDS)
def test_ready_leaves_out_features_without_token_by_default(
    client: TestClient, headers: dict[str, str]
) -> None:
    # No probes registered (no lifespan) -> 503 not ready; never 401.
    resp = client.get("/ready", headers=headers)
    assert resp.status_code == 503
    assert resp.json() == {"status": "not_ready", "checks": []}


def test_ready_without_token_still_gives_200_when_ready(client: TestClient) -> None:
    clear_probes()
    register_probe("stub", lambda: ProbeResult(name="stub", ok=True))
    try:
        resp = client.get("/ready")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ready",
            "checks": [{"name": "stub", "ok": True, "detail": None}],
        }
    finally:
        clear_probes()


@pytest.mark.parametrize("token", ["", "   ", "\t\n"], ids=["empty", "spaces", "whitespace"])
def test_blank_token_counts_as_no_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, token: str
) -> None:
    _set_token(monkeypatch, token)
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer "}).status_code == 401
    assert "features" not in client.get("/ready").json()


def test_spaces_token_set_in_code_counts_as_no_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A token that skips the env loader (which strips) must not be matched
    # by a bearer made of the same spaces.
    spaces = get_settings().model_copy(update={"metrics_auth_token": "   "})
    monkeypatch.setattr(metrics_access, "get_settings", lambda: spaces)
    resp = client.get("/metrics", headers={"Authorization": "Bearer    "})
    assert resp.status_code == 401


@pytest.mark.parametrize("value", ["false", "0", "no", "off", "", "maybe", "disabled"])
def test_opt_in_off_or_unclear_stays_closed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _allow_unauthenticated(monkeypatch, value)
    assert client.get("/metrics").status_code == 401
    assert "features" not in client.get("/ready").json()


@pytest.mark.parametrize("value", ["true", "1", "TRUE"])
def test_opt_in_opens_both_without_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _allow_unauthenticated(monkeypatch, value)
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "http_requests_total" in metrics.text
    ready = client.get("/ready")
    assert ready.status_code == 503
    assert set(ready.json()) == {"status", "checks", "features"}


def test_opt_in_is_ignored_when_token_set(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _allow_unauthenticated(monkeypatch, "true")
    _set_token(monkeypatch, _TOKEN)
    assert client.get("/metrics").status_code == 401
    assert "features" not in client.get("/ready").json()
    authed = {"Authorization": f"Bearer {_TOKEN}"}
    assert client.get("/metrics", headers=authed).status_code == 200
    assert "features" in client.get("/ready", headers=authed).json()


def test_token_never_shows_in_a_refusal(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    made_up = "made-up-metrics-token-5531"
    _set_token(monkeypatch, made_up)
    with capture_logs() as logs:
        for headers in ({}, {"Authorization": f"Bearer {made_up}x"}):
            metrics = client.get("/metrics", headers=headers)
            ready = client.get("/ready", headers=headers)
            assert made_up not in metrics.text
            assert made_up not in str(metrics.headers)
            assert made_up not in ready.text
    assert any(e["event"] == "metrics_access_denied" for e in logs)
    assert made_up not in str(logs)


# ---------------------------------------------------------------------------
# Guard on: missing / malformed / wrong bearer -> 401
# ---------------------------------------------------------------------------


def test_metrics_requires_bearer_when_token_set(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_token(monkeypatch, _TOKEN)
    resp = client.get("/metrics")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "metrics_auth_required"
    assert resp.headers.get("www-authenticate") == "Bearer"


def test_wrong_bearer_denied(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_token(monkeypatch, _TOKEN)
    resp = client.get("/metrics", headers={"Authorization": "Bearer not-the-token"})
    assert resp.status_code == 401


def test_non_bearer_scheme_denied(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_token(monkeypatch, _TOKEN)
    resp = client.get("/metrics", headers={"Authorization": f"Basic {_TOKEN}"})
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Guard on: correct bearer admits; liveness always open
# ---------------------------------------------------------------------------


def test_correct_bearer_admits_metrics(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_token(monkeypatch, _TOKEN)
    resp = client.get("/metrics", headers={"Authorization": f"Bearer {_TOKEN}"})
    assert resp.status_code == 200


def test_correct_bearer_admits_ready(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_token(monkeypatch, _TOKEN)
    resp = client.get("/ready", headers={"Authorization": f"Bearer {_TOKEN}"})
    assert resp.status_code != 401
    assert set(resp.json()) == {"status", "checks", "features"}


def test_healthz_never_guarded(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_token(monkeypatch, _TOKEN)
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


# ---------------------------------------------------------------------------
# Guard on: /ready serves the bare verdict without a valid bearer (#3594)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer not-the-token"},
        {"Authorization": f"Basic {_TOKEN}"},
        {"Authorization": "Bearer"},
    ],
    ids=["no-header", "wrong-bearer", "non-bearer-scheme", "empty-bearer"],
)
def test_ready_without_valid_bearer_serves_verdict_only(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, headers: dict[str, str]
) -> None:
    _set_token(monkeypatch, _TOKEN)
    resp = client.get("/ready", headers=headers)
    # No probes registered (no lifespan) -> 503 not-ready; never 401.
    assert resp.status_code == 503
    assert resp.json() == {"status": "not_ready", "checks": []}


def test_ready_header_less_probe_gets_200_when_ready(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_token(monkeypatch, _TOKEN)
    clear_probes()
    register_probe("stub", lambda: ProbeResult(name="stub", ok=True))
    try:
        resp = client.get("/ready")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ready"
        assert [c["name"] for c in body["checks"]] == ["stub"]
        assert "features" not in body
    finally:
        clear_probes()
