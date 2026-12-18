# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Wave C of the built-in connector sweep: GitHub, Argo CD and Prometheus.

Covers the gaps this sweep fixed. All names, hosts and secrets are made up.

* URL paths: an Argo CD name of ``.`` or ``..`` (or with a control
  character), a Prometheus ``prometheus.get`` path with an empty, dot or
  encoded part, and a GitHub target whose host names ``owner/..`` are
  refused before any request.
* Broken answers fail: an Argo CD list, a Prometheus read, a GitHub issue
  list, search, sub-issue list, comment list or tree in the wrong shape
  raises, and never reads as "nothing there".
* Cut lists say so: GitHub sub-issues past the page cap give
  ``sub_issues_complete: false``; a search with no usable total fails.
* Error text stays out: the Prometheus probe reason and the GitHub
  workflow check name only the error class and HTTP status.
* Second tenant: each request goes out with the calling tenant's secret.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import respx

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.argocd.connector import ArgoCdConnector
from meho_backplane.connectors.argocd.routes import APP_DELETE_ROUTE, APP_GET_ROUTE, route_path
from meho_backplane.connectors.github.composites._git import git_tree_view_composite
from meho_backplane.connectors.github.composites._issues import (
    issue_search_composite,
    issue_view_composite,
)
from meho_backplane.connectors.github.connector import GitHubRestConnector
from meho_backplane.connectors.github.session import DEFAULT_GITHUB_API_URL, GitHubPATCredentials
from meho_backplane.connectors.github.workflow_check import ticket_event_workflow_check
from meho_backplane.connectors.prometheus.connector import (
    PrometheusConnector,
    PrometheusReadOnlyError,
    _enforce_read_only,
)
from meho_backplane.connectors.schemas import AuthModel

#: A made-up secret that must never show up in an error, reason or result.
_CANARY = "wave-c-canary-s3cr3t-do-not-leak"

_TENANT_ONE = UUID(int=1)
_TENANT_TWO = UUID(int=2)


def _operator(tenant_id: UUID = _TENANT_ONE) -> Operator:
    return Operator(
        sub=f"op-wave-c-{tenant_id.int}",
        name="Wave C Test",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )


@dataclass
class _Target:
    name: str
    host: str
    port: int | None = None
    secret_ref: str | None = "targets/wave-c"
    auth_model: str | None = AuthModel.SHARED_SERVICE_ACCOUNT.value
    extras: dict[str, Any] = field(default_factory=dict)
    id: UUID = field(default_factory=uuid4)
    tenant_id: UUID = _TENANT_ONE


# ---------------------------------------------------------------------------
# Argo CD: names in URL paths
# ---------------------------------------------------------------------------

_ARGO_HOST = "argocd-wave-c.test.invalid"
_ARGO_BASE = f"https://{_ARGO_HOST}"


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "..",
        "...",
        "a..b",
        "a/b",
        "a/../b",
        "a\\b",
        "a%2Fb",
        "a%2fb",
        "%2e%2e",
        "%2E%2E",
        "app\x00",
        "app\nx",
        "app\x7f",
        "app\x85",
    ],
)
def test_argocd_route_path_refuses_a_name_that_is_not_one_plain_part(name: str) -> None:
    with pytest.raises(ValueError, match="one plain path part"):
        route_path(APP_DELETE_ROUTE, name=name)


@pytest.mark.parametrize("name", [None, 7, ["guestbook"]])
def test_argocd_route_path_refuses_a_name_that_is_not_text(name: Any) -> None:
    with pytest.raises(ValueError):
        route_path(APP_GET_ROUTE, name=name)


@pytest.mark.parametrize(
    ("name", "path"),
    [
        ("guestbook", "/api/v1/applications/guestbook"),
        ("my.app", "/api/v1/applications/my.app"),
        ("my-app.v2", "/api/v1/applications/my-app.v2"),
    ],
)
def test_argocd_route_path_keeps_a_plain_name_in_one_part(name: str, path: str) -> None:
    assert route_path(APP_GET_ROUTE, name=name) == path


def _argo_connector(tokens: dict[UUID, str] | None = None) -> ArgoCdConnector:
    async def loader(target: Any, operator: Operator) -> dict[str, str]:
        return {"token": (tokens or {}).get(operator.tenant_id, "argo-made-up-token")}

    return ArgoCdConnector(credentials_loader=loader)


@respx.mock
async def test_argocd_app_get_of_dot_dot_sends_nothing() -> None:
    connector = _argo_connector()
    with pytest.raises(ValueError):
        await connector.app_get(_operator(), _Target(name="argo", host=_ARGO_HOST), {"name": ".."})
    assert respx.calls.call_count == 0
    await connector.aclose()


# ---------------------------------------------------------------------------
# Argo CD: list answers
# ---------------------------------------------------------------------------

_ARGO_LISTS = [
    ("app_list", "/api/v1/applications"),
    ("appproject_list", "/api/v1/projects"),
    ("repo_list", "/api/v1/repositories"),
    ("cluster_list", "/api/v1/clusters"),
]


@pytest.mark.parametrize(("handler", "path"), _ARGO_LISTS)
@pytest.mark.parametrize(
    "body",
    [
        [{"metadata": {"name": "a"}}],
        {"items": _CANARY},
        {"items": {"metadata": {"name": "a"}}},
        {"items": [None]},
        {"items": [{"metadata": {"name": "a"}}, _CANARY]},
    ],
)
@respx.mock
async def test_argocd_list_in_the_wrong_shape_fails(handler: str, path: str, body: Any) -> None:
    respx.get(f"{_ARGO_BASE}{path}").mock(return_value=httpx.Response(200, json=body))
    connector = _argo_connector()
    with pytest.raises(RuntimeError) as caught:
        await getattr(connector, handler)(_operator(), _Target(name="argo", host=_ARGO_HOST), {})
    assert _CANARY not in str(caught.value)
    await connector.aclose()


@pytest.mark.parametrize(("handler", "path"), _ARGO_LISTS)
@pytest.mark.parametrize("body", [{"items": None, "metadata": {}}, {"metadata": {}}])
@respx.mock
async def test_argocd_empty_list_is_still_an_answer(handler: str, path: str, body: Any) -> None:
    """ArgoCD sends ``items: null`` (or no ``items``) for an empty list."""
    respx.get(f"{_ARGO_BASE}{path}").mock(return_value=httpx.Response(200, json=body))
    connector = _argo_connector()
    result = await getattr(connector, handler)(
        _operator(), _Target(name="argo", host=_ARGO_HOST), {}
    )
    assert result.get("items") is None
    await connector.aclose()


@respx.mock
async def test_argocd_cluster_list_still_drops_each_cluster_config() -> None:
    respx.get(f"{_ARGO_BASE}/api/v1/clusters").mock(
        return_value=httpx.Response(
            200,
            json={"items": [{"name": "in-cluster", "config": {"bearerToken": _CANARY}}]},
        )
    )
    connector = _argo_connector()
    result = await connector.cluster_list(_operator(), _Target(name="argo", host=_ARGO_HOST), {})
    assert result["items"] == [{"name": "in-cluster"}]
    assert _CANARY not in repr(result)
    await connector.aclose()


@respx.mock
async def test_argocd_same_named_target_of_a_second_tenant_uses_its_own_token() -> None:
    route = respx.get(f"{_ARGO_BASE}/api/v1/applications").mock(
        return_value=httpx.Response(200, json={"items": []})
    )
    connector = _argo_connector({_TENANT_ONE: "token-one", _TENANT_TWO: "token-two"})
    for tenant_id, token in ((_TENANT_ONE, "token-one"), (_TENANT_TWO, "token-two")):
        target = _Target(name="argo", host=_ARGO_HOST, tenant_id=tenant_id)
        await connector.app_list(_operator(tenant_id), target, {})
        assert route.calls.last.request.headers["Authorization"] == f"Bearer {token}"
    await connector.aclose()


# ---------------------------------------------------------------------------
# Prometheus: the path check of prometheus.get
# ---------------------------------------------------------------------------

_PROM_HOST = "prometheus-wave-c.test.invalid"
_PROM_BASE = f"https://{_PROM_HOST}"


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1//admin/tsdb/snapshot",
        "/api/v1/%61dmin/tsdb/snapshot",
        "/api/v1/%2e%2e/-/reload",
        "/api/v1/./admin/tsdb/snapshot",
        "/api/v1/query/..",
        "/api/v1/query?query=up",
        "/api/v1/query#x",
        "/api/v1/la\\bels",
        "/api/v1/query\n",
        "/api/v1/query ",
        "/api/v1/",
        "/api/v1/query/",
        "/api/v1/admin",
        "/api/v1/ADMIN/tsdb/snapshot",
        "/api/v1/Admin",
    ],
)
def test_prometheus_gate_refuses_a_path_with_an_odd_part(path: str) -> None:
    with pytest.raises(PrometheusReadOnlyError):
        _enforce_read_only("GET", path)


@pytest.mark.parametrize(
    "path",
    ["/api/v1/status/buildinfo", "/api/v1/label/job/values", "/api/v1/targets/metadata"],
)
def test_prometheus_gate_allows_a_plain_read_path(path: str) -> None:
    _enforce_read_only("GET", path)


@respx.mock
async def test_prometheus_get_of_a_double_slash_admin_path_sends_nothing() -> None:
    connector = PrometheusConnector()
    with pytest.raises(PrometheusReadOnlyError):
        await connector.raw_get(
            _operator(),
            _Target(name="prom", host=_PROM_HOST, secret_ref=None),
            {"path": "/api/v1//admin/tsdb/snapshot"},
        )
    assert respx.calls.call_count == 0
    await connector.aclose()


# ---------------------------------------------------------------------------
# Prometheus: answers in the wrong shape
# ---------------------------------------------------------------------------

_PROM_READS: list[tuple[str, str, dict[str, Any]]] = [
    ("query", "/api/v1/query", {"query": "up"}),
    ("query_range", "/api/v1/query_range", {"query": "up", "start": 1, "end": 2, "step": "1s"}),
    ("series", "/api/v1/series", {"match": ["up"]}),
    ("labels", "/api/v1/labels", {}),
    ("targets", "/api/v1/targets", {}),
    ("rules", "/api/v1/rules", {}),
    ("alerts", "/api/v1/alerts", {}),
]

_BAD_PROM_BODIES: dict[str, list[Any]] = {
    "query": [
        {"status": "error", "error": _CANARY},
        {"status": "success"},
        {"status": "success", "data": {"resultType": _CANARY, "result": []}},
        {"status": "success", "data": {"resultType": "vector", "result": _CANARY}},
        {"status": "success", "data": {"resultType": "vector", "result": [None]}},
        {"status": "success", "data": {"resultType": "scalar", "result": [1]}},
        [_CANARY],
    ],
    "query_range": [
        {"status": "success", "data": {"resultType": "matrix", "result": {"x": _CANARY}}},
        {"status": "success", "data": []},
    ],
    "series": [
        {"status": "success", "data": {"x": _CANARY}},
        {"status": "success", "data": [_CANARY]},
        {"status": "success", "data": None},
    ],
    "labels": [
        {"status": "success", "data": [1, 2]},
        {"status": "success", "data": _CANARY},
    ],
    "targets": [
        {"status": "success", "data": {}},
        {"status": "success", "data": {"activeTargets": None}},
        {"status": "success", "data": {"activeTargets": [_CANARY]}},
        {"status": "success", "data": []},
    ],
    "rules": [
        {"status": "success", "data": {"groups": _CANARY}},
        {"status": "success", "data": {}},
    ],
    "alerts": [
        {"status": "success", "data": {"alerts": _CANARY}},
        {"status": "success"},
    ],
}


@pytest.mark.parametrize(
    ("handler", "path", "params", "body"),
    [
        (handler, path, params, body)
        for handler, path, params in _PROM_READS
        for body in _BAD_PROM_BODIES[handler]
    ],
)
@respx.mock
async def test_prometheus_read_in_the_wrong_shape_fails(
    handler: str, path: str, params: dict[str, Any], body: Any
) -> None:
    respx.get(f"{_PROM_BASE}{path}").mock(return_value=httpx.Response(200, json=body))
    connector = PrometheusConnector()
    target = _Target(name="prom", host=_PROM_HOST, secret_ref=None)
    with pytest.raises(RuntimeError) as caught:
        await getattr(connector, handler)(_operator(), target, params)
    assert _CANARY not in str(caught.value)
    await connector.aclose()


@pytest.mark.parametrize(
    ("handler", "path", "body"),
    [
        ("query", "/api/v1/query", {"resultType": "scalar", "result": [1.0, "2"]}),
        ("query", "/api/v1/query", {"resultType": "string", "result": [1.0, "x"]}),
        ("series", "/api/v1/series", []),
        ("labels", "/api/v1/labels", ["__name__", "job"]),
        ("targets", "/api/v1/targets", {"activeTargets": [], "droppedTargets": [{}]}),
        ("rules", "/api/v1/rules", {"groups": []}),
        ("alerts", "/api/v1/alerts", {"alerts": []}),
    ],
)
@respx.mock
async def test_prometheus_read_of_a_real_answer_shape_passes(
    handler: str, path: str, body: Any
) -> None:
    params = {"query": "up", "match": ["up"]} if handler in ("query", "series") else {}
    respx.get(f"{_PROM_BASE}{path}").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": body})
    )
    connector = PrometheusConnector()
    target = _Target(name="prom", host=_PROM_HOST, secret_ref=None)
    result = await getattr(connector, handler)(_operator(), target, params)
    assert result["data"] == body
    await connector.aclose()


@respx.mock
async def test_prometheus_targets_with_no_target_list_is_not_zero_down() -> None:
    """A broken answer must not give ``target_health_totals`` of all zeros."""
    respx.get(f"{_PROM_BASE}/api/v1/targets").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": {}})
    )
    connector = PrometheusConnector()
    with pytest.raises(RuntimeError, match="activeTargets"):
        await connector.targets(
            _operator(), _Target(name="prom", host=_PROM_HOST, secret_ref=None), {}
        )
    await connector.aclose()


@pytest.mark.parametrize("status", [403, 500])
@respx.mock
async def test_prometheus_probe_reason_holds_no_answer_text(status: int) -> None:
    respx.get(f"{_PROM_BASE}/api/v1/status/buildinfo").mock(
        return_value=httpx.Response(status, json={"error": _CANARY})
    )
    connector = PrometheusConnector()
    result = await connector.probe(_Target(name="prom", host=_PROM_HOST, secret_ref=None))
    assert result.ok is False
    assert result.reason == f"HTTPStatusError: HTTP {status}"
    await connector.aclose()


@respx.mock
async def test_prometheus_probe_reason_of_a_failed_connection_is_the_class_only() -> None:
    respx.get(f"{_PROM_BASE}/api/v1/status/buildinfo").mock(
        side_effect=httpx.ConnectError(f"connect failed {_CANARY}")
    )
    connector = PrometheusConnector()
    result = await connector.probe(_Target(name="prom", host=_PROM_HOST, secret_ref=None))
    assert result.reason == "ConnectError"
    await connector.aclose()


_PROM_QUERIES = [
    ("query", "/api/v1/query", {"query": "up"}),
    ("query_range", "/api/v1/query_range", {"query": "up", "start": 1, "end": 2, "step": "1s"}),
]
_VECTOR = {"resultType": "vector", "result": [{"metric": {}, "value": [1, "1"]}]}


@pytest.mark.parametrize(("handler", "path", "params"), _PROM_QUERIES)
@pytest.mark.parametrize("status", [200, 422])
@respx.mock
async def test_prometheus_query_with_a_store_down_fails_and_asks_for_no_partial_answer(
    handler: str, path: str, params: dict[str, Any], status: int
) -> None:
    body = {"status": "error", "errorType": "internal", "error": f"store down {_CANARY}"}
    route = respx.get(f"{_PROM_BASE}{path}").mock(return_value=httpx.Response(status, json=body))
    connector = PrometheusConnector()
    target = _Target(name="prom", host=_PROM_HOST, secret_ref=None)
    with pytest.raises((httpx.HTTPStatusError, RuntimeError)) as caught:
        await getattr(connector, handler)(_operator(), target, params)
    assert _CANARY not in str(caught.value)
    assert route.calls.last.request.url.params["partial_response"] == "false"
    await connector.aclose()


@pytest.mark.parametrize(("handler", "path", "params"), _PROM_QUERIES)
@respx.mock
async def test_prometheus_query_with_a_note_only_warning_still_answers(
    handler: str, path: str, params: dict[str, Any]
) -> None:
    body = {"status": "success", "data": _VECTOR, "warnings": ["query hit the lookback limit"]}
    route = respx.get(f"{_PROM_BASE}{path}").mock(return_value=httpx.Response(200, json=body))
    connector = PrometheusConnector()
    target = _Target(name="prom", host=_PROM_HOST, secret_ref=None)
    result = await getattr(connector, handler)(_operator(), target, params)
    assert result["warnings"] == body["warnings"]
    assert route.calls.last.request.url.params["partial_response"] == "false"
    await connector.aclose()


_PROM_LIST_READS = [
    ("series", "/api/v1/series", {"match": ["up"]}),
    ("labels", "/api/v1/labels", {}),
    ("targets", "/api/v1/targets", {}),
    ("rules", "/api/v1/rules", {}),
    ("alerts", "/api/v1/alerts", {}),
]


@pytest.mark.parametrize(("handler", "path", "params"), _PROM_LIST_READS)
@pytest.mark.parametrize("status", [200, 422, 500])
@respx.mock
async def test_prometheus_list_read_with_a_store_down_fails_and_asks_for_no_partial_answer(
    handler: str, path: str, params: dict[str, Any], status: int
) -> None:
    body = {"status": "error", "errorType": "internal", "error": f"store down {_CANARY}"}
    route = respx.get(f"{_PROM_BASE}{path}").mock(return_value=httpx.Response(status, json=body))
    connector = PrometheusConnector()
    target = _Target(name="prom", host=_PROM_HOST, secret_ref=None)
    with pytest.raises((httpx.HTTPStatusError, RuntimeError)) as caught:
        await getattr(connector, handler)(_operator(), target, params)
    assert _CANARY not in str(caught.value)
    assert route.calls.last.request.url.params["partial_response"] == "false"
    await connector.aclose()


@pytest.mark.parametrize(
    ("handler", "path", "field"),
    [("rules", "/api/v1/rules", "groups"), ("alerts", "/api/v1/alerts", "alerts")],
)
@respx.mock
async def test_prometheus_null_list_from_thanos_reads_as_none(
    handler: str, path: str, field: str
) -> None:
    body = {"status": "success", "data": {field: None}}
    respx.get(f"{_PROM_BASE}{path}").mock(return_value=httpx.Response(200, json=body))
    connector = PrometheusConnector()
    target = _Target(name="prom", host=_PROM_HOST, secret_ref=None)
    assert await getattr(connector, handler)(_operator(), target, {}) == body
    await connector.aclose()


@pytest.mark.parametrize(
    ("handler", "path", "data"),
    [
        ("rules", "/api/v1/rules", {}),
        ("alerts", "/api/v1/alerts", {}),
        ("alerts", "/api/v1/alerts", None),
        ("targets", "/api/v1/targets", {"activeTargets": None}),
        ("series", "/api/v1/series", None),
        ("labels", "/api/v1/labels", None),
    ],
)
@respx.mock
async def test_prometheus_missing_or_null_list_that_must_be_there_raises(
    handler: str, path: str, data: Any
) -> None:
    body = {"status": "success", "data": data}
    respx.get(f"{_PROM_BASE}{path}").mock(return_value=httpx.Response(200, json=body))
    connector = PrometheusConnector()
    target = _Target(name="prom", host=_PROM_HOST, secret_ref=None)
    params = {"match": ["up"]} if handler == "series" else {}
    with pytest.raises(RuntimeError):
        await getattr(connector, handler)(_operator(), target, params)
    await connector.aclose()


@respx.mock
async def test_prometheus_second_tenant_reads_with_its_own_token() -> None:
    tokens = {_TENANT_ONE: "prom-one", _TENANT_TWO: "prom-two"}

    async def loader(target: Any, operator: Operator) -> dict[str, object]:
        return {"token": tokens[operator.tenant_id]}

    route = respx.get(f"{_PROM_BASE}/api/v1/alerts").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": {"alerts": []}})
    )
    connector = PrometheusConnector(secret_loader=loader)
    for tenant_id, token in tokens.items():
        target = _Target(name="prom", host=_PROM_HOST, tenant_id=tenant_id)
        await connector.alerts(_operator(tenant_id), target, {})
        assert route.calls.last.request.headers["Authorization"] == f"Bearer {token}"
    await connector.aclose()


# ---------------------------------------------------------------------------
# GitHub: lists, search and trees
# ---------------------------------------------------------------------------


class _Session:
    """Answers ``_get_json`` from a path map; a value may be a function of the params."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self._answers = answers
        self.calls: list[tuple[str, dict[str, Any] | None, UUID]] = []

    async def mount_op_path(self, target: Any, path: str, operator: Operator) -> str:
        return path

    async def _get_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
    ) -> Any:
        self.calls.append((path, params, operator.tenant_id))
        value = self._answers[path]
        if callable(value):
            value = value(params or {})
        if isinstance(value, Exception):
            raise value
        return value


def _status_error(code: int, text: str = "") -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://api.github.com/x")
    response = httpx.Response(code, request=request, json={"message": text})
    return httpx.HTTPStatusError(f"http_{code} {text}", request=request, response=response)


_ISSUE_PATH = "/repos/acme/widgets/issues/5"
_SUB_PATH = f"{_ISSUE_PATH}/sub_issues"


def _issue_answers(sub_issues: Any) -> dict[str, Any]:
    return {
        _ISSUE_PATH: {"number": 5, "id": 905, "title": "Five", "state": "open", "comments": 0},
        f"{_ISSUE_PATH}/parent": _status_error(404),
        _SUB_PATH: sub_issues,
    }


async def _view(session: _Session, tenant_id: UUID = _TENANT_ONE) -> dict[str, Any]:
    return await issue_view_composite(
        operator=_operator(tenant_id),
        target=object(),
        params={"owner": "acme", "repo": "widgets", "issue_number": 5},
        connector=session,  # type: ignore[arg-type]
    )


def _sub_issue(number: int) -> dict[str, Any]:
    return {"number": number, "id": number, "title": "x", "state": "open"}


async def test_github_sub_issues_past_the_page_cap_are_not_complete() -> None:
    full_page = [_sub_issue(n) for n in range(100)]
    session = _Session(_issue_answers(lambda params: full_page))
    result = await _view(session)
    assert result["sub_issues_complete"] is False
    assert len(result["sub_issues"]) == 1000


async def test_github_sub_issues_ending_in_a_short_page_are_complete() -> None:
    pages = {1: [_sub_issue(n) for n in range(100)], 2: [_sub_issue(100)]}
    session = _Session(_issue_answers(lambda params: pages[params["page"]]))
    result = await _view(session)
    assert result["sub_issues_complete"] is True
    assert len(result["sub_issues"]) == 101


async def test_github_pull_request_has_no_sub_issues_and_that_is_complete() -> None:
    answers = _issue_answers(_status_error(404))
    answers[_ISSUE_PATH] = {**answers[_ISSUE_PATH], "pull_request": {"url": "x"}}
    result = await _view(_Session(answers))
    assert result["sub_issues"] == []
    assert result["sub_issues_complete"] is True


async def test_github_sub_issues_404_for_a_plain_issue_fails() -> None:
    session = _Session(_issue_answers(_status_error(404, _CANARY)))
    with pytest.raises(httpx.HTTPStatusError):
        await _view(session)


async def test_github_sub_issues_404_on_a_later_page_fails() -> None:
    pages: dict[int, Any] = {1: [_sub_issue(n) for n in range(100)], 2: _status_error(404)}
    answers = _issue_answers(lambda params: pages[params["page"]])
    answers[_ISSUE_PATH] = {**answers[_ISSUE_PATH], "pull_request": {"url": "x"}}
    with pytest.raises(httpx.HTTPStatusError):
        await _view(_Session(answers))


@pytest.mark.parametrize("answer", [{"items": []}, [None], [_CANARY], None])
async def test_github_sub_issue_answer_in_the_wrong_shape_fails(answer: Any) -> None:
    session = _Session(_issue_answers(answer))
    with pytest.raises(RuntimeError) as caught:
        await _view(session)
    assert _CANARY not in str(caught.value)


async def test_github_issue_view_of_a_second_tenant_reads_as_that_tenant() -> None:
    session = _Session(_issue_answers([]))
    await _view(session, _TENANT_TWO)
    assert {tenant for _, _, tenant in session.calls} == {_TENANT_TWO}


async def _search(session: _Session, **params: Any) -> dict[str, Any]:
    return await issue_search_composite(
        operator=_operator(),
        target=object(),
        params={"owner": "acme", "repo": "widgets", **params},
        connector=session,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize("total", [None, "3", True, -1, 2.5])
async def test_github_search_without_a_usable_total_fails(total: Any) -> None:
    answer: dict[str, Any] = {"items": [], "incomplete_results": False}
    if total is not None:
        answer["total_count"] = total
    session = _Session({"/search/issues": answer})
    with pytest.raises(RuntimeError, match="total_count"):
        await _search(session, phrase="flaky")


@pytest.mark.parametrize("flag", [None, "false", 0, 1])
async def test_github_search_without_a_true_or_false_incomplete_flag_fails(flag: Any) -> None:
    answer: dict[str, Any] = {"items": [], "total_count": 0}
    if flag is not None:
        answer["incomplete_results"] = flag
    session = _Session({"/search/issues": answer})
    with pytest.raises(RuntimeError, match="incomplete"):
        await _search(session, phrase="flaky")


async def test_github_search_that_timed_out_is_not_complete() -> None:
    answer = {"items": [], "total_count": 0, "incomplete_results": True}
    result = await _search(_Session({"/search/issues": answer}), phrase="flaky")
    assert result["complete"] is False


@pytest.mark.parametrize(
    "answer",
    [
        [],
        {"total_count": 1, "items": None, "incomplete_results": False},
        {"total_count": 1, "items": [_CANARY], "incomplete_results": False},
    ],
)
async def test_github_search_answer_in_the_wrong_shape_fails(answer: Any) -> None:
    session = _Session({"/search/issues": answer})
    with pytest.raises(RuntimeError) as caught:
        await _search(session, phrase="flaky")
    assert _CANARY not in str(caught.value)


@pytest.mark.parametrize("answer", [{"message": _CANARY}, [None], None])
async def test_github_issue_list_in_the_wrong_shape_fails(answer: Any) -> None:
    session = _Session({"/repos/acme/widgets/issues": answer})
    with pytest.raises(RuntimeError) as caught:
        await _search(session)
    assert _CANARY not in str(caught.value)


async def test_github_comment_list_in_the_wrong_shape_fails() -> None:
    answers = _issue_answers([])
    answers[_ISSUE_PATH] = {**answers[_ISSUE_PATH], "comments": 2}
    answers[f"{_ISSUE_PATH}/comments"] = {"message": _CANARY}
    session = _Session(answers)
    with pytest.raises(RuntimeError) as caught:
        await issue_view_composite(
            operator=_operator(),
            target=object(),
            params={"owner": "acme", "repo": "widgets", "issue_number": 5, "comments_limit": 2},
            connector=session,  # type: ignore[arg-type]
        )
    assert _CANARY not in str(caught.value)


_TREE_PATH = "/repos/acme/widgets/git/trees/main"


async def _tree(answer: Any) -> dict[str, Any]:
    return await git_tree_view_composite(
        operator=_operator(),
        target=object(),
        params={"owner": "acme", "repo": "widgets", "tree": "main"},
        connector=_Session({_TREE_PATH: answer}),  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    "answer",
    [
        {"sha": "a" * 40, "truncated": False},
        {"sha": "a" * 40, "tree": None, "truncated": False},
        {"sha": "a" * 40, "tree": [None], "truncated": False},
        {"sha": "a" * 40, "tree": []},
        {"sha": "a" * 40, "tree": [], "truncated": "false"},
        [],
        None,
        _CANARY,
    ],
)
async def test_github_tree_in_the_wrong_shape_fails(answer: Any) -> None:
    with pytest.raises(RuntimeError) as caught:
        await _tree(answer)
    assert _CANARY not in str(caught.value)


async def test_github_cut_tree_keeps_its_truncated_flag() -> None:
    result = await _tree({"sha": "a" * 40, "tree": [{"path": "README.md"}], "truncated": True})
    assert result["truncated"] is True
    assert result["entry_count"] == 1


# ---------------------------------------------------------------------------
# GitHub: the target's own repository, and the workflow check's error text
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "acme/..",
        "../widgets",
        "api.github.com/repos/acme/.",
        "api.github.com/acme/wid%2Fgets",
        "acme/wid gets",
        "api.github.com/repos/acme/widgets/actions/secrets",
        "api.github.com/repos/acme/widgets/",
    ],
)
@respx.mock
async def test_github_fingerprint_refuses_a_host_that_names_no_plain_repo(host: str) -> None:
    async def loader(target: Any, operator: Operator) -> GitHubPATCredentials:
        return GitHubPATCredentials(token=_CANARY)

    connector = GitHubRestConnector(credentials_loader=loader)
    result = await connector.fingerprint(_Target(name="gh", host=host), _operator())
    assert result.reachable is False
    assert result.reason == "other"
    assert respx.calls.call_count == 0
    assert _CANARY not in repr(result)
    await connector.aclose()


@respx.mock
async def test_github_fingerprint_of_a_plain_repo_still_reads_it() -> None:
    async def loader(target: Any, operator: Operator) -> GitHubPATCredentials:
        return GitHubPATCredentials(token="ghp_made_up")

    route = respx.get(f"{DEFAULT_GITHUB_API_URL}/repos/acme/.github").mock(
        return_value=httpx.Response(200, json={"id": 1, "full_name": "acme/.github"})
    )
    respx.get(f"{DEFAULT_GITHUB_API_URL}/repos/acme/.github/contents/.github/workflows").mock(
        return_value=httpx.Response(404, json={"message": "Not Found"})
    )
    connector = GitHubRestConnector(credentials_loader=loader)
    result = await connector.fingerprint(_Target(name="gh", host="acme/.github"), _operator())
    assert result.reachable is True
    assert route.called
    await connector.aclose()


@pytest.mark.parametrize("failure", [_status_error(403, _CANARY), _status_error(500, _CANARY)])
async def test_github_workflow_check_error_holds_no_answer_text(
    failure: httpx.HTTPStatusError,
) -> None:
    session = _Session({"/repos/acme/widgets/contents/.github/workflows": failure})
    result = await ticket_event_workflow_check(
        session,  # type: ignore[arg-type]
        SimpleNamespace(),
        _operator(),
        "acme/widgets",
    )
    assert result["workflow_check"] == "unknown"
    code = failure.response.status_code
    assert result["workflow_check_error"].endswith(f"HTTPStatusError HTTP {code}")
    assert _CANARY not in repr(result)
