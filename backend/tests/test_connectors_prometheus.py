# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the Prometheus connector (Initiative #2228 / Task #2234).

Coverage matrix (per the Task #2234 acceptance criteria):

* **Registration** — ``prometheus`` resolves via ``register_connector_v2``
  (versioned triple + wildcard) and appears in ``all_connectors_v2()``.
* **Read-only gate** — a non-``/api/v1/`` path or a non-GET method is
  rejected before any upstream call (``respx`` records zero requests); the
  ``/api/v1/admin/`` blocklist and the ``..`` traversal guard hold.
* **Optional auth** — a ``secret_ref=None`` target dispatches ``query``
  with no ``Authorization`` header and no credential-loader call; a target
  with a Bearer ``token`` secret sends ``Authorization: Bearer``; a
  ``username``/``password`` secret sends ``Authorization: Basic``.
* **Fingerprint** — round-trips a recorded ``buildinfo`` fixture and
  surfaces a ``flavour`` hint distinguishing thanos/mimir from vanilla
  prometheus.
* **Recorded-fixture ops** — ``query`` / ``query_range`` / ``targets``
  round-trip recorded response fixtures and hit the correct wire path.
* **Derived numeric samples (#2871)** — ``query`` / ``query_range`` carry
  ``value_num`` / ``values_num`` per sample and ``first_sample_value`` on the
  envelope (``NaN`` / ``+-Inf`` / unparseable -> null); the raw ``value`` /
  ``values`` stay byte-identical; and a real result drives a threshold sensor
  end-to-end through the untouched checks evaluator (#2504).
* **Derived target health (#3673)** — ``targets`` carries flat
  ``target_health`` rows and ``target_health_totals``; a missing or odd
  ``health`` counts as ``unknown``; the raw ``data`` stays byte-identical.

The wire is mocked with ``respx``; the credential loader is injected so
Vault is never touched. Handlers are invoked directly (not through the DB
dispatcher) so the suite stays a pure unit test.
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.checks.assertions import AssertionSpec, SelectSpec, ThresholdCompare
from meho_backplane.checks.evaluate import evaluate_assertion
from meho_backplane.connectors.prometheus import (
    PROMETHEUS_OPS,
    PROMETHEUS_WHEN_TO_USE_BY_GROUP,
    PrometheusConnector,
)
from meho_backplane.connectors.prometheus.connector import (
    PrometheusAnswerError,
    PrometheusReadOnlyError,
    _enforce_read_only,
)
from meho_backplane.connectors.prometheus.ops_read import (
    _augment_numeric_samples,
    _augment_target_health,
    _numeric_sample_value,
    _sample_pair_value,
)
from meho_backplane.connectors.registry import all_connectors_v2
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import reset_handler_cache
from meho_backplane.settings import get_settings
from tests.conftest import MehoLogs

_HOST = "prometheus.test.invalid"
_BASE = f"https://{_HOST}"


def _operator() -> Operator:
    return Operator(
        sub="operator@test",
        name="Op",
        email=None,
        raw_jwt="jwt",
        tenant_id=uuid.UUID(int=1),
        tenant_role=TenantRole.OPERATOR,
    )


def _target(*, secret_ref: str | None = None, extras: dict[str, Any] | None = None) -> Any:
    return SimpleNamespace(
        id=uuid.UUID(int=7),
        tenant_id=uuid.UUID(int=1),
        name="prom-1",
        host=_HOST,
        port=None,
        secret_ref=secret_ref,
        extras=extras or {},
    )


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def test_registers_versioned_and_wildcard() -> None:
    """Importing the package self-registers both the triple and the wildcard."""
    v2 = all_connectors_v2()
    assert v2[("prometheus", "2.x", "prometheus-api")] is PrometheusConnector
    assert v2[("prometheus", "", "")] is PrometheusConnector


def test_connector_class_attrs() -> None:
    assert PrometheusConnector.product == "prometheus"
    assert PrometheusConnector.version == "2.x"
    assert PrometheusConnector.impl_id == "prometheus-api"
    # Loses the resolver tie-break to nothing but beats a priority-0 shim.
    assert PrometheusConnector.priority == 1


def test_ops_shape_is_read_only() -> None:
    """All eight ops are safe, no-approval, read-only, and covered by a group blurb."""
    op_ids = {op.op_id for op in PROMETHEUS_OPS}
    assert op_ids == {
        "prometheus.query",
        "prometheus.query_range",
        "prometheus.series",
        "prometheus.labels",
        "prometheus.targets",
        "prometheus.rules",
        "prometheus.alerts",
        "prometheus.get",
    }
    for op in PROMETHEUS_OPS:
        assert op.safety_level == "safe"
        assert op.requires_approval is False
        assert "read-only" in op.tags
        assert op.parameter_schema.get("additionalProperties") is False
        assert op.group_key in PROMETHEUS_WHEN_TO_USE_BY_GROUP


# ---------------------------------------------------------------------------
# Read-only gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/api/v1/query"),
        ("DELETE", "/api/v1/query"),
        ("GET", "/-/reload"),
        ("GET", "/metrics"),
        ("GET", "/api/v1/admin/tsdb/delete_series"),
        ("GET", "/api/v1/../-/reload"),
        # Encoded dot segments: Prometheus decodes the path, then cleans it.
        ("GET", "/api/v1/%2e%2e/-/reload"),
        ("GET", "/api/v1/%2E%2e/-/reload"),
        ("GET", "/api/v1/.%2e/-/reload"),
        ("GET", "/api/v1/%252e%252e/-/reload"),
        ("GET", "/api/v1/query%2f..%2f..%2f-/reload"),
        ("GET", "/api/v1/..%5c-/reload"),
        ("GET", "/api/v1/..;/-/reload"),
        ("GET", "/api/v1/./query"),
        # Encoded seven times: still changing after the decode limit.
        ("GET", "/api/v1/%" + "25" * 6 + "2e%" + "25" * 6 + "2e/-/reload"),
        # The admin blocklist checks the decoded path.
        ("GET", "/api/v1/%61dmin/tsdb/snapshot"),
        ("GET", "/api/v1/%2561dmin/tsdb/snapshot"),
        # The client drops a fragment, so ``..#x`` reaches the server as ``..``.
        ("GET", "/api/v1/..#x"),
        ("GET", "/api/v1/%2e%2e#"),
        ("GET", "/api/v1/query#x"),
        ("GET", "/api/v1/query?query=up#x"),
        # A decoded ``?`` or ``#`` ends the segment.
        ("GET", "/api/v1/..%23/-/reload"),
        ("GET", "/api/v1/..%3f/-/reload"),
        # The server collapses ``//`` and ignores ``;`` parameters before routing.
        ("GET", "/api/v1/admin"),
        ("GET", "/api/v1/admin/"),
        ("GET", "/api/v1//admin/tsdb/snapshot"),
        ("GET", "/api/v1/%2fadmin/tsdb/snapshot"),
        ("GET", "/api/v1/%252fadmin/tsdb/snapshot"),
        ("GET", "/api/v1/%5cadmin/tsdb/snapshot"),
        ("GET", "/api/v1/admin;x/tsdb/snapshot"),
    ],
)
def test_gate_rejects(method: str, path: str) -> None:
    with pytest.raises(PrometheusReadOnlyError):
        _enforce_read_only(method, path)


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/query",
        "/api/v1/label/job.name/values",
        "/api/v1/query?query=up%2e%2e",
        "/api/v1/series?match[]=a/../b",
        "/api/v1/query?query=a%23b",
        "/api/v1/label/administrator/values",
        "/api/v1/status/config",
    ],
)
def test_gate_allows_read_path(path: str) -> None:
    _enforce_read_only("GET", path)  # must not raise


@respx.mock
@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/%2e%2e/-/reload",
        "/api/v1/..#x",
        "/api/v1/%2e%2e#",
        "/api/v1//admin/tsdb/snapshot",
        "/api/v1/admin",
    ],
)
async def test_passthrough_rejects_encoded_traversal_with_no_upstream_call(path: str) -> None:
    connector = PrometheusConnector()
    with pytest.raises(PrometheusReadOnlyError):
        await connector.raw_get(_operator(), _target(), {"path": path})
    assert respx.calls.call_count == 0
    await connector.aclose()


@respx.mock
async def test_passthrough_rejects_off_allowlist_with_no_upstream_call() -> None:
    """The gate fires before any HTTP request leaves the process."""
    connector = PrometheusConnector()
    target = _target()
    with pytest.raises(PrometheusReadOnlyError):
        await connector.raw_get(_operator(), target, {"path": "/-/reload"})
    assert respx.calls.call_count == 0
    await connector.aclose()


# ---------------------------------------------------------------------------
# Optional auth
# ---------------------------------------------------------------------------


@respx.mock
async def test_query_no_secret_sends_no_auth_and_skips_loader() -> None:
    loader_calls: list[Any] = []

    async def _loader(target: Any, operator: Any) -> dict[str, object]:
        loader_calls.append(target)
        return {"token": "unused"}

    route = respx.get(f"{_BASE}/api/v1/query").mock(
        return_value=httpx.Response(
            200, json={"status": "success", "data": {"resultType": "vector", "result": []}}
        )
    )
    connector = PrometheusConnector(secret_loader=_loader)
    result = await connector.query(_operator(), _target(secret_ref=None), {"query": "up"})
    assert result["status"] == "success"
    assert route.called
    # No credential load attempted; no Authorization header on the wire.
    assert loader_calls == []
    assert "authorization" not in {k.lower() for k in route.calls.last.request.headers}
    # PromQL forwarded as a query param.
    assert route.calls.last.request.url.params.get("query") == "up"
    await connector.aclose()


@respx.mock
async def test_query_bearer_token_sends_authorization() -> None:
    async def _loader(target: Any, operator: Any) -> dict[str, object]:
        return {"token": "s3cr3t-bearer\n"}

    route = respx.get(f"{_BASE}/api/v1/query").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": {}})
    )
    connector = PrometheusConnector(secret_loader=_loader)
    await connector.query(_operator(), _target(secret_ref="kv/prom"), {"query": "up"})
    # Newline stripped by strip_credential_value.
    assert route.calls.last.request.headers["Authorization"] == "Bearer s3cr3t-bearer"
    await connector.aclose()


@respx.mock
async def test_query_basic_auth_sends_authorization() -> None:
    async def _loader(target: Any, operator: Any) -> dict[str, object]:
        return {"username": "u", "password": "p"}

    route = respx.get(f"{_BASE}/api/v1/query").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": {}})
    )
    connector = PrometheusConnector(secret_loader=_loader)
    await connector.query(_operator(), _target(secret_ref="kv/prom"), {"query": "up"})
    # base64("u:p") == "dTpw"
    assert route.calls.last.request.headers["Authorization"] == "Basic dTpw"
    await connector.aclose()


# ---------------------------------------------------------------------------
# Path prefix (Mimir)
# ---------------------------------------------------------------------------


@respx.mock
async def test_path_prefix_applied_to_wire_but_gate_checks_logical() -> None:
    route = respx.get(f"{_BASE}/prometheus/api/v1/query").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": {}})
    )
    connector = PrometheusConnector()
    target = _target(extras={"path_prefix": "/prometheus", "flavour": "mimir"})
    await connector.query(_operator(), target, {"query": "up"})
    assert route.called
    await connector.aclose()


# ---------------------------------------------------------------------------
# Recorded-fixture ops
# ---------------------------------------------------------------------------


_QUERY_FIXTURE = {
    "status": "success",
    "data": {
        "resultType": "vector",
        "result": [
            {
                "metric": {"__name__": "up", "job": "prometheus", "instance": "localhost:9090"},
                "value": [1721000000, "1"],
            }
        ],
    },
}

_QUERY_RANGE_FIXTURE = {
    "status": "success",
    "data": {
        "resultType": "matrix",
        "result": [
            {
                "metric": {"__name__": "up", "job": "node"},
                "values": [[1721000000, "1"], [1721000015, "1"]],
            }
        ],
    },
}

_TARGETS_FIXTURE = {
    "status": "success",
    "data": {
        "activeTargets": [
            {
                "scrapeUrl": "http://localhost:9090/metrics",
                "health": "up",
                "lastError": "",
                "labels": {"job": "prometheus"},
            },
            {
                "scrapeUrl": "http://node:9100/metrics",
                "health": "down",
                "lastError": "connection refused",
                "labels": {"job": "node"},
            },
        ],
        "droppedTargets": [],
    },
}


@respx.mock
async def test_query_roundtrips_fixture() -> None:
    route = respx.get(f"{_BASE}/api/v1/query").mock(
        return_value=httpx.Response(200, json=_QUERY_FIXTURE)
    )
    connector = PrometheusConnector()
    result = await connector.query(
        _operator(), _target(), {"query": "up", "time": "2024-07-15T00:00:00Z"}
    )
    assert result["data"]["resultType"] == "vector"
    # Raw wire value is left byte-identical.
    assert result["data"]["result"][0]["value"] == [1721000000, "1"]
    # Derived numerics: per-sample value_num + envelope first_sample_value.
    assert result["data"]["result"][0]["value_num"] == 1.0
    assert result["first_sample_value"] == 1.0
    assert route.calls.last.request.url.params.get("time") == "2024-07-15T00:00:00Z"
    await connector.aclose()


@respx.mock
async def test_query_range_roundtrips_fixture() -> None:
    route = respx.get(f"{_BASE}/api/v1/query_range").mock(
        return_value=httpx.Response(200, json=_QUERY_RANGE_FIXTURE)
    )
    connector = PrometheusConnector()
    result = await connector.query_range(
        _operator(),
        _target(),
        {"query": "up", "start": "1721000000", "end": "1721000015", "step": "15s"},
    )
    assert result["data"]["resultType"] == "matrix"
    series = result["data"]["result"][0]
    # Raw wire values are left byte-identical.
    assert series["values"] == [[1721000000, "1"], [1721000015, "1"]]
    # Derived numerics: values_num parallel to values + envelope alias.
    assert series["values_num"] == [1.0, 1.0]
    assert result["first_sample_value"] == 1.0
    params = route.calls.last.request.url.params
    assert params.get("query") == "up"
    assert params.get("step") == "15s"
    await connector.aclose()


@respx.mock
async def test_targets_roundtrips_fixture() -> None:
    route = respx.get(f"{_BASE}/api/v1/targets").mock(
        return_value=httpx.Response(200, json=_TARGETS_FIXTURE)
    )
    connector = PrometheusConnector()
    result = await connector.targets(_operator(), _target(), {"state": "active"})
    assert len(result["data"]["activeTargets"]) == 2
    # Raw wire body is left byte-identical beside the derived members.
    assert result["data"] == _TARGETS_FIXTURE["data"]
    assert result["status"] == _TARGETS_FIXTURE["status"]
    assert route.calls.last.request.url.params.get("state") == "active"
    await connector.aclose()


@respx.mock
async def test_targets_augments_health_columns() -> None:
    respx.get(f"{_BASE}/api/v1/targets").mock(
        return_value=httpx.Response(200, json=_TARGETS_FIXTURE)
    )
    connector = PrometheusConnector()
    result = await connector.targets(_operator(), _target(), {})
    assert result["target_health"] == [
        {
            "health": "up",
            "job": "prometheus",
            "instance": None,
            "scrape_pool": None,
            "scrape_url": "http://localhost:9090/metrics",
            "last_scrape": None,
            "last_error": "",
            "has_last_error": False,
        },
        {
            "health": "down",
            "job": "node",
            "instance": None,
            "scrape_pool": None,
            "scrape_url": "http://node:9100/metrics",
            "last_scrape": None,
            "last_error": "connection refused",
            "has_last_error": True,
        },
    ]
    assert result["target_health_totals"] == {"up": 1, "down": 1, "unknown": 0}
    await connector.aclose()


def test_augment_target_health_buckets_missing_and_odd_health_as_unknown() -> None:
    payload: dict[str, Any] = {
        "status": "success",
        "data": {
            "activeTargets": [
                {"health": "unknown", "labels": {"job": "a", "instance": "a:1"}},
                {"labels": {"job": "b"}},
                {"health": "", "lastError": None},
                {"health": "UP"},
                "not-a-target",
            ],
            "droppedTargets": [],
        },
    }
    out = _augment_target_health(payload)
    assert [row["health"] for row in out["target_health"]] == ["unknown"] * 4
    assert out["target_health"][0]["instance"] == "a:1"
    assert out["target_health"][2]["has_last_error"] is False
    assert out["target_health_totals"] == {"up": 0, "down": 0, "unknown": 4}


def test_augment_target_health_omits_rows_without_active_targets() -> None:
    payload: dict[str, Any] = {
        "status": "success",
        "data": {"activeTargets": [], "droppedTargets": [{"scrapePool": "node"}]},
    }
    out = _augment_target_health(payload)
    assert "target_health" not in out
    assert out["target_health_totals"] == {"up": 0, "down": 0, "unknown": 0}
    assert out["data"] == {"activeTargets": [], "droppedTargets": [{"scrapePool": "node"}]}


@respx.mock
async def test_series_uses_repeated_match_param() -> None:
    route = respx.get(f"{_BASE}/api/v1/series").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": []})
    )
    connector = PrometheusConnector()
    await connector.series(_operator(), _target(), {"match": ["up", 'node_load1{job="node"}']})
    match_values = route.calls.last.request.url.params.get_list("match[]")
    assert match_values == ["up", 'node_load1{job="node"}']
    await connector.aclose()


# ---------------------------------------------------------------------------
# Fingerprint
# ---------------------------------------------------------------------------


_BUILDINFO_FIXTURE = {
    "status": "success",
    "data": {
        "version": "2.53.0",
        "revision": "1a2b3c4d",
        "branch": "HEAD",
        "buildUser": "root@builder",
        "buildDate": "20240701-00:00:00",
        "goVersion": "go1.22.4",
    },
}


def _mock_fingerprint_endpoints(
    *, active: int = 2, firing: int = 1, groups: int = 3, ready: int = 200
) -> None:
    respx.get(f"{_BASE}/api/v1/status/buildinfo").mock(
        return_value=httpx.Response(200, json=_BUILDINFO_FIXTURE)
    )
    respx.get(f"{_BASE}/-/ready").mock(return_value=httpx.Response(ready, text="Ready"))
    respx.get(f"{_BASE}/api/v1/targets").mock(
        return_value=httpx.Response(
            200,
            json={"status": "success", "data": {"activeTargets": [{}] * active}},
        )
    )
    respx.get(f"{_BASE}/api/v1/alerts").mock(
        return_value=httpx.Response(
            200,
            json={
                "status": "success",
                "data": {"alerts": ([{"state": "firing"}] * firing + [{"state": "pending"}])},
            },
        )
    )
    respx.get(f"{_BASE}/api/v1/rules").mock(
        return_value=httpx.Response(
            200, json={"status": "success", "data": {"groups": [{}] * groups}}
        )
    )


@respx.mock
async def test_fingerprint_roundtrips_buildinfo_default_flavour() -> None:
    _mock_fingerprint_endpoints()
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target())
    assert fp.reachable is True
    assert fp.product == "prometheus"
    assert fp.version == "2.53.0"
    assert fp.edition == "prometheus"
    assert fp.extras["flavour"] == "prometheus"
    assert fp.extras["revision"] == "1a2b3c4d"
    assert fp.extras["active_targets"] == 2
    assert fp.extras["firing_alerts"] == 1
    assert fp.extras["rule_groups"] == 3
    assert fp.extras["ready"] is True
    await connector.aclose()


@respx.mock
async def test_fingerprint_flavour_hint_thanos() -> None:
    _mock_fingerprint_endpoints()
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target(extras={"flavour": "thanos"}))
    assert fp.extras["flavour"] == "thanos"
    assert fp.edition == "thanos"
    await connector.aclose()


@respx.mock
async def test_fingerprint_flavour_hint_mimir() -> None:
    _mock_fingerprint_endpoints()
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target(extras={"flavour": "mimir"}))
    assert fp.extras["flavour"] == "mimir"
    await connector.aclose()


@respx.mock
async def test_fingerprint_bad_flavour_falls_back_to_prometheus() -> None:
    _mock_fingerprint_endpoints()
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target(extras={"flavour": "victoria"}))
    assert fp.extras["flavour"] == "prometheus"
    await connector.aclose()


@respx.mock
async def test_fingerprint_best_effort_augments_survive_404() -> None:
    """A backend that 404s targets/alerts/rules still fingerprints reachable."""
    respx.get(f"{_BASE}/api/v1/status/buildinfo").mock(
        return_value=httpx.Response(200, json=_BUILDINFO_FIXTURE)
    )
    respx.get(f"{_BASE}/-/ready").mock(return_value=httpx.Response(404))
    respx.get(f"{_BASE}/api/v1/targets").mock(return_value=httpx.Response(404))
    respx.get(f"{_BASE}/api/v1/alerts").mock(return_value=httpx.Response(404))
    respx.get(f"{_BASE}/api/v1/rules").mock(return_value=httpx.Response(404))
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target(extras={"flavour": "thanos"}))
    assert fp.reachable is True
    assert fp.version == "2.53.0"
    assert fp.extras["active_targets"] is None
    assert fp.extras["firing_alerts"] is None
    assert fp.extras["rule_groups"] is None
    assert fp.extras["ready"] is False
    await connector.aclose()


@respx.mock
async def test_fingerprint_unreachable_when_buildinfo_fails() -> None:
    respx.get(f"{_BASE}/api/v1/status/buildinfo").mock(return_value=httpx.Response(500))
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target())
    assert fp.reachable is False
    assert "error" in fp.extras
    assert fp.extras["flavour"] == "prometheus"
    await connector.aclose()


@respx.mock
async def test_probe_ok_and_failure() -> None:
    respx.get(f"{_BASE}/api/v1/status/buildinfo").mock(
        return_value=httpx.Response(200, json=_BUILDINFO_FIXTURE)
    )
    connector = PrometheusConnector()
    ok = await connector.probe(_target())
    assert ok.ok is True
    await connector.aclose()

    respx.get(f"{_BASE}/api/v1/status/buildinfo").mock(return_value=httpx.Response(503))
    connector2 = PrometheusConnector()
    bad = await connector2.probe(_target())
    assert bad.ok is False
    assert bad.reason
    await connector2.aclose()


# ---------------------------------------------------------------------------
# Derived numeric samples (#2871)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1", 1.0),
        ("0", 0.0),
        ("3.14", 3.14),
        ("-2.5", -2.5),
        ("1.5e9", 1.5e9),
        ("NaN", None),
        ("+Inf", None),
        ("-Inf", None),
        ("Inf", None),
        ("", None),
        ("not-a-number", None),
    ],
)
def test_numeric_sample_value_parses_finite_floats_only(raw: str, expected: float | None) -> None:
    """Finite floats parse; NaN / +-Inf / unparseable derive to None (fail-safe null)."""
    result = _numeric_sample_value(raw)
    if expected is None:
        assert result is None
    else:
        assert result == pytest.approx(expected)


@pytest.mark.parametrize("raw", [1, 1.0, None, ["1"], {"v": "1"}, True])
def test_numeric_sample_value_non_string_is_none(raw: Any) -> None:
    """Only JSON-string samples derive a number; a non-string never coerces."""
    assert _numeric_sample_value(raw) is None


@pytest.mark.parametrize(
    "sample,expected",
    [
        ([1721000000, "1"], 1.0),
        ([1721000000.5, "2.5"], 2.5),
        ([1721000000, "NaN"], None),
        ([1721000000, "oops"], None),
        ([1721000000], None),  # too short to be a sample pair
        ([1, "2", "3"], None),  # too long to be a sample pair
        ("nope", None),  # not a list
        (None, None),
        ([1721000000, 5], None),  # value slot is not a string
    ],
)
def test_sample_pair_value(sample: Any, expected: float | None) -> None:
    result = _sample_pair_value(sample)
    if expected is None:
        assert result is None
    else:
        assert result == pytest.approx(expected)


def test_augment_vector_adds_value_num_and_envelope_alias() -> None:
    payload = {
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [
                {"metric": {"__name__": "up"}, "value": [1721000000, "7"]},
                {"metric": {"__name__": "up", "n": "2"}, "value": [1721000000, "NaN"]},
            ],
        },
    }
    out = _augment_numeric_samples(payload)
    assert out is payload  # mutated in place, same object returned
    assert out["data"]["result"][0]["value_num"] == 7.0
    assert out["data"]["result"][1]["value_num"] is None  # NaN -> null
    # Raw wire values left byte-identical.
    assert out["data"]["result"][0]["value"] == [1721000000, "7"]
    assert out["data"]["result"][1]["value"] == [1721000000, "NaN"]
    # Envelope alias = first sample's number.
    assert out["first_sample_value"] == 7.0


def test_augment_matrix_adds_values_num_parallel_to_values() -> None:
    payload = {
        "status": "success",
        "data": {
            "resultType": "matrix",
            "result": [
                {
                    "metric": {"__name__": "up"},
                    "values": [[1721000000, "1"], [1721000015, "+Inf"], [1721000030, "3"]],
                },
                {"metric": {"n": "2"}, "values": [[1721000000, "9"]]},
            ],
        },
    }
    out = _augment_numeric_samples(payload)
    assert out["data"]["result"][0]["values_num"] == [1.0, None, 3.0]  # +Inf -> null
    assert out["data"]["result"][1]["values_num"] == [9.0]
    # Raw wire values left byte-identical.
    assert out["data"]["result"][0]["values"][1] == [1721000015, "+Inf"]
    # Envelope alias = first series' first sample.
    assert out["first_sample_value"] == 1.0


def test_augment_scalar_surfaces_only_envelope_alias() -> None:
    """A scalar result is a bare [ts, 'val'] pair -- only the envelope alias applies."""
    payload = {"status": "success", "data": {"resultType": "scalar", "result": [1721000000, "42"]}}
    out = _augment_numeric_samples(payload)
    assert out["first_sample_value"] == 42.0
    # The bare pair is untouched (no dict to hang value_num on).
    assert out["data"]["result"] == [1721000000, "42"]


def test_augment_string_result_alias_null_for_label_string() -> None:
    payload = {
        "status": "success",
        "data": {"resultType": "string", "result": [1721000000, "hello"]},
    }
    out = _augment_numeric_samples(payload)
    assert out["first_sample_value"] is None


def test_augment_empty_vector_alias_is_null() -> None:
    payload = {"status": "success", "data": {"resultType": "vector", "result": []}}
    out = _augment_numeric_samples(payload)
    assert out["first_sample_value"] is None
    assert out["data"]["result"] == []


def test_augment_error_envelope_gets_null_alias_and_is_otherwise_untouched() -> None:
    payload = {"status": "error", "errorType": "bad_data", "error": "parse error at char 3"}
    out = _augment_numeric_samples(payload)
    assert out["first_sample_value"] is None
    assert out["status"] == "error"
    assert out["error"] == "parse error at char 3"


@respx.mock
async def test_first_sample_value_drives_threshold_sensor_end_to_end() -> None:
    """The reporter's live repro end-to-end through the untouched checks evaluator.

    ``vector(1)`` -> ``$.first_sample_value`` with ``threshold gt critical: 0``
    fires ``critical``, because the derived alias is a real float. Asserting
    the raw JSON-string path (``$.data.result[0].value[1]``) still lands in
    ``unknown`` -- the exact ergonomic gap #2871 closes -- proving the fix is
    the derived field, not any change to ``_compare_threshold`` (#2504).
    """
    respx.get(f"{_BASE}/api/v1/query").mock(
        return_value=httpx.Response(
            200,
            json={
                "status": "success",
                "data": {
                    "resultType": "vector",
                    "result": [{"metric": {}, "value": [1786369537.197, "1"]}],
                },
            },
        )
    )
    connector = PrometheusConnector()
    body = await connector.query(_operator(), _target(), {"query": "vector(1)"})
    await connector.aclose()

    now = datetime.now(UTC)
    fires = evaluate_assertion(
        AssertionSpec(
            select=SelectSpec(path="$.first_sample_value"),
            compare=ThresholdCompare(type="threshold", op="gt", critical=0),
        ),
        body,
        now=now,
    )
    assert fires.state == "critical"
    assert fires.value == 1.0

    raw = evaluate_assertion(
        AssertionSpec(
            select=SelectSpec(path="$.data.result[0].value[1]"),
            compare=ThresholdCompare(type="threshold", op="gt", critical=0),
        ),
        body,
        now=now,
    )
    assert raw.state == "unknown"


# ---------------------------------------------------------------------------
# Dispatch: a redirect answer ends the call
# ---------------------------------------------------------------------------

_PROM_CONNECTOR_ID = "prometheus-api-2.x"
_LABELS_FIXTURE = {"status": "success", "data": ["__name__", "job"]}


def _dispatch_target() -> Any:
    target = _target()
    target.product = "prometheus"
    target.fingerprint = SimpleNamespace(version="2.x")
    target.preferred_impl_id = None
    target.auth_model = None
    target.verify_tls = True
    target.tls_ca_pin = None
    target.tls_server_name = None
    return target


@pytest.fixture
def _prometheus_dispatch(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setattr(
        "meho_backplane.operations.typed_register.encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    )
    get_settings.cache_clear()
    reset_dispatcher_caches()
    reset_handler_cache()
    yield
    reset_dispatcher_caches()
    reset_handler_cache()
    get_settings.cache_clear()


async def _dispatch_prometheus(op_id: str, params: dict[str, Any]) -> Any:
    await PrometheusConnector.register_operations()
    return await dispatch(
        operator=_operator(),
        connector_id=_PROM_CONNECTOR_ID,
        op_id=op_id,
        target=_dispatch_target(),
        params=params,
    )


class _FailingBody(httpx.AsyncByteStream):
    """An answer body whose read fails."""

    async def __aiter__(self) -> AsyncIterator[bytes]:
        raise httpx.ReadError("the body read failed")
        yield b""  # makes this an async generator


@pytest.mark.asyncio
@pytest.mark.parametrize("failing_body", [False, True], ids=["body", "failing-body"])
@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_get_ends_on_a_redirect_answer(
    _prometheus_dispatch: None,
    meho_logs: MehoLogs,
    status: int,
    absolute: bool,
    failing_body: bool,
) -> None:
    """prometheus.get sends one request; a redirect answer ends the call with an error."""
    path_mark, query_mark = ("zq" + secrets.token_hex(12) for _ in range(2))
    location = f"/api/v1/status/{path_mark}?mark={query_mark}"
    if absolute:
        location = f"{_BASE}{location}"
    headers = {"Location": location}
    answer = (
        httpx.Response(status, headers=headers, stream=_FailingBody())
        if failing_body
        else httpx.Response(status, headers=headers)
    )
    with respx.mock(base_url=_BASE, assert_all_called=False) as mock:
        first = mock.get("/api/v1/labels").mock(return_value=answer)
        other = mock.route(path__startswith="/api/v1/status").respond(200, json=_LABELS_FIXTURE)
        result = await _dispatch_prometheus("prometheus.get", {"path": "/api/v1/labels"})

    assert result.status == "error"
    assert result.extras["error_code"] == "connector_error"
    assert result.extras["http_status"] == status
    assert result.extras["exception_message"] == (
        f"Redirect response {status} from {_HOST} to {_HOST}, not followed."
    )
    places = {"answer": str(result.model_dump(mode="json")), "log": meho_logs.text()}
    for place, text in places.items():
        for mark in (path_mark, query_mark):
            assert mark not in text, f"a mark of the address is in the {place}"
    assert first.call_count == 1
    assert other.call_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "params"),
    [("prometheus.get", {"path": "/api/v1/labels"}), ("prometheus.labels", {})],
)
async def test_reads_without_a_redirect_return_the_answer(
    _prometheus_dispatch: None, op_id: str, params: dict[str, Any]
) -> None:
    with respx.mock(base_url=_BASE, assert_all_called=False) as mock:
        route = mock.get("/api/v1/labels").respond(200, json=_LABELS_FIXTURE)
        result = await _dispatch_prometheus(op_id, params)

    assert result.status == "ok", result.error
    assert route.call_count == 1
    assert result.result["data"] == _LABELS_FIXTURE["data"]


_OTHER_HOST = "other-prometheus.test.invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("location", "text"),
    [
        (
            f"https://{_OTHER_HOST}/api/v1/status/next",
            f"Redirect response 302 from {_HOST} to {_OTHER_HOST}, not followed.",
        ),
        (
            f"https://{_HOST}:9443/api/v1/status/next",
            f"Redirect response 302 from {_HOST} to {_HOST}, not followed.",
        ),
        (None, f"Redirect response 302 from {_HOST}, with no Location header."),
    ],
    ids=["other-host", "other-port", "no-location"],
)
async def test_get_reads_no_body_of_any_redirect_answer(
    _prometheus_dispatch: None, location: str | None, text: str
) -> None:
    """Every redirect answer that prometheus.get does not follow gives one request."""
    headers = {} if location is None else {"Location": location}
    with respx.mock(assert_all_called=False) as mock:
        first = mock.get(f"{_BASE}/api/v1/labels").mock(
            side_effect=lambda _request: httpx.Response(302, headers=headers, stream=_FailingBody())
        )
        rest = mock.route().respond(200, json=_LABELS_FIXTURE)
        result = await _dispatch_prometheus("prometheus.get", {"path": "/api/v1/labels"})

    assert first.call_count == 1
    assert rest.call_count == 0
    assert result.status == "error"
    assert result.extras["error_code"] == "connector_error"
    assert result.extras["http_status"] == 302
    assert result.extras["exception_message"] == text


# ---------------------------------------------------------------------------
# Bad 200 answers fail closed
# ---------------------------------------------------------------------------

_CANARY = "zq" + secrets.token_hex(12)

#: 200 answers that are not a Prometheus success envelope. The canary sits in
#: the bodies that can carry text, so a check can prove it is never echoed.
_BAD_ANSWERS: dict[str, httpx.Response] = {
    "empty": httpx.Response(200, content=b""),
    "not-json": httpx.Response(200, content=f"<html>{_CANARY}</html>".encode()),
    "list": httpx.Response(200, json=[_CANARY]),
    "string": httpx.Response(200, json=_CANARY),
    "no-status": httpx.Response(200, json={"data": {"activeTargets": []}}),
    "error-status": httpx.Response(200, json={"status": "error", "error": _CANARY}),
}


def _copy(answer: httpx.Response) -> httpx.Response:
    return httpx.Response(answer.status_code, content=answer.content, headers=answer.headers)


@pytest.mark.parametrize("kind", list(_BAD_ANSWERS))
@pytest.mark.parametrize(
    ("op", "path", "params"),
    [
        ("query", "/api/v1/query", {"query": "up"}),
        ("targets", "/api/v1/targets", {}),
        ("alerts", "/api/v1/alerts", {}),
        ("raw_get", "/api/v1/labels", {"path": "/api/v1/labels"}),
    ],
)
@respx.mock
async def test_bad_200_answer_raises_without_echo(
    kind: str, op: str, path: str, params: dict[str, Any]
) -> None:
    """A 200 body that is not a success envelope raises; the error holds no body text."""
    respx.get(f"{_BASE}{path}").mock(return_value=_copy(_BAD_ANSWERS[kind]))
    connector = PrometheusConnector()
    with pytest.raises(PrometheusAnswerError) as caught:
        await getattr(connector, op)(_operator(), _target(), params)
    assert _CANARY not in str(caught.value)
    await connector.aclose()


@pytest.mark.parametrize(
    "data",
    [{}, None, {"activeTargets": None}, {"activeTargets": "x"}, [], {"droppedTargets": []}],
    ids=["no-list", "data-null", "list-null", "list-string", "data-list", "dropped-only"],
)
def test_targets_without_active_list_is_not_zero_down(data: Any) -> None:
    """No activeTargets list means unknown health, never totals of zero."""
    with pytest.raises(PrometheusAnswerError):
        _augment_target_health({"status": "success", "data": data})
    with pytest.raises(PrometheusAnswerError):
        _augment_target_health({"status": "success", "data": data}, "active")


def test_targets_dropped_read_may_leave_out_active_list() -> None:
    payload = {"status": "success", "data": {"droppedTargets": [{"scrapePool": "node"}]}}
    out = _augment_target_health(payload, "dropped")
    assert out["target_health_totals"] == {"up": 0, "down": 0, "unknown": 0}
    assert "target_health" not in out
    with pytest.raises(PrometheusAnswerError):
        _augment_target_health({"status": "success", "data": None}, "dropped")


@respx.mock
async def test_targets_empty_active_list_still_counts_zero() -> None:
    """A real empty list is a real answer: zero targets, nothing unknown."""
    respx.get(f"{_BASE}/api/v1/targets").mock(
        return_value=httpx.Response(
            200, json={"status": "success", "data": {"activeTargets": [], "droppedTargets": []}}
        )
    )
    connector = PrometheusConnector()
    out = await connector.targets(_operator(), _target(), {})
    assert out["target_health_totals"] == {"up": 0, "down": 0, "unknown": 0}
    await connector.aclose()


@pytest.mark.parametrize("kind", list(_BAD_ANSWERS))
@respx.mock
async def test_fingerprint_and_probe_refuse_bad_buildinfo(kind: str) -> None:
    respx.get(f"{_BASE}/api/v1/status/buildinfo").mock(
        side_effect=lambda _request: _copy(_BAD_ANSWERS[kind])
    )
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target())
    probe = await connector.probe(_target())
    await connector.aclose()
    assert fp.reachable is False
    assert fp.extras["error"] == "PrometheusAnswerError: other"
    assert probe.ok is False
    for text in (str(fp.model_dump(mode="json")), str(probe.model_dump(mode="json"))):
        assert _CANARY not in text


@respx.mock
async def test_fingerprint_bad_count_answers_stay_unknown() -> None:
    """A bad answer on a best-effort count leaves that count None, not 0."""
    respx.get(f"{_BASE}/api/v1/status/buildinfo").mock(
        return_value=httpx.Response(200, json=_BUILDINFO_FIXTURE)
    )
    respx.get(f"{_BASE}/-/ready").mock(return_value=httpx.Response(200, text="Ready"))
    respx.get(f"{_BASE}/api/v1/targets").mock(return_value=httpx.Response(200, content=b"oops"))
    respx.get(f"{_BASE}/api/v1/alerts").mock(return_value=httpx.Response(200, content=b""))
    respx.get(f"{_BASE}/api/v1/rules").mock(
        return_value=httpx.Response(200, json={"status": "error"})
    )
    connector = PrometheusConnector()
    fp = await connector.fingerprint(_target())
    await connector.aclose()
    assert fp.reachable is True
    assert fp.extras["active_targets"] is None
    assert fp.extras["firing_alerts"] is None
    assert fp.extras["rule_groups"] is None


@pytest.mark.asyncio
async def test_dispatch_bad_answer_hides_token_and_body(
    _prometheus_dispatch: None, meho_logs: MehoLogs, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the dispatcher: an error result, and no token or body text anywhere."""
    token = "zq" + secrets.token_hex(12)

    async def _loader(target: Any, operator: Any) -> dict[str, object]:
        return {"token": token}

    monkeypatch.setattr(
        "meho_backplane.connectors.prometheus.connector._default_secret_loader", _loader
    )
    target = _dispatch_target()
    target.secret_ref = "kv/prom"
    await PrometheusConnector.register_operations()
    with respx.mock(base_url=_BASE) as mock:
        route = mock.get("/api/v1/targets").respond(200, json={"status": "error", "error": _CANARY})
        result = await dispatch(
            operator=_operator(),
            connector_id=_PROM_CONNECTOR_ID,
            op_id="prometheus.targets",
            target=target,
            params={},
        )
    assert route.calls.last.request.headers["Authorization"] == f"Bearer {token}"
    assert result.status == "error"
    assert result.extras["error_code"] == "connector_error"
    places = {"answer": str(result.model_dump(mode="json")), "log": meho_logs.text()}
    for place, text in places.items():
        for mark in (token, _CANARY):
            assert mark not in text, f"a secret or body mark is in the {place}"


@respx.mock
async def test_second_tenant_bad_answer_does_not_touch_first() -> None:
    """Two tenants on one connector: each reads with its own login, a bad answer stays its own."""
    host_b = "prometheus-b.test.invalid"
    tenant_b = uuid.UUID(int=2)
    operator_b = _operator().model_copy(update={"tenant_id": tenant_b, "sub": "operator@b"})
    target_b = _target(secret_ref="kv/b")
    target_b.host, target_b.tenant_id, target_b.id = host_b, tenant_b, uuid.UUID(int=8)
    target_a = _target(secret_ref="kv/a")
    seen: list[tuple[uuid.UUID, uuid.UUID]] = []

    async def _loader(target: Any, operator: Operator) -> dict[str, object]:
        seen.append((target.tenant_id, operator.tenant_id))
        return {"token": f"token-{target.tenant_id.int}"}

    route_a = respx.get(f"{_BASE}/api/v1/targets").mock(
        return_value=httpx.Response(200, json=_TARGETS_FIXTURE)
    )
    route_b = respx.get(f"https://{host_b}/api/v1/targets").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": {}})
    )
    connector = PrometheusConnector(secret_loader=_loader)
    with pytest.raises(PrometheusAnswerError):
        await connector.targets(operator_b, target_b, {})
    out_a = await connector.targets(_operator(), target_a, {})
    await connector.aclose()

    assert out_a["target_health_totals"]["up"] >= 1
    assert seen == [(tenant_b, tenant_b), (uuid.UUID(int=1), uuid.UUID(int=1))]
    assert route_b.calls.last.request.headers["Authorization"] == "Bearer token-2"
    assert route_a.calls.last.request.headers["Authorization"] == "Bearer token-1"
