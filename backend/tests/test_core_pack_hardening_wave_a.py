# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Built-in connectors: partial lists say so, odd answers fail, dot path parts are refused.

One file for the wave across Loki, Tempo, Proxmox, Harbor, Kubernetes and
Keycloak. Each test drives the changed function with a stand-in for the
wire, so it checks what goes out and what comes back without a server:

* a list cut by a limit or a page carries ``complete: False`` (or reads on
  to the last page), and a short list carries ``complete: True``;
* an answer with the wrong shape raises instead of passing as an empty or
  partial list;
* a value for a URL path part that is empty, ``.`` or ``..``, or that is
  not one path part (``/``, ``\\``, an encoded dot or slash, a control
  character) is refused before a request is sent;
* a list limit outside its bounds is not sent as is;
* a kubeconfig parse error does not repeat the YAML text, which can hold
  a token;
* each page of a multi-page read goes out with the caller's own login,
  also when callers of two tenants read the same target.
"""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import pytest
import yaml
from kubernetes_asyncio import client as k8s_client

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.harbor._paths import (
    _PROJECT_REPOSITORIES_PATH,
    HarborPathValueError,
    encode_segment,
    fill_path,
)
from meho_backplane.connectors.harbor.connector import HarborConnector
from meho_backplane.connectors.harbor.typed_ops import HARBOR_TYPED_OPS
from meho_backplane.connectors.harbor.typed_reads import (
    HarborListError,
    _list_rows,
    harbor_repository_list_impl,
)
from meho_backplane.connectors.keycloak.connector import KeycloakConnector
from meho_backplane.connectors.keycloak.ops_read import _capped_rows
from meho_backplane.connectors.kubernetes._path_guard import (
    KubernetesPathValueError,
    guard_ws_api_client,
    refuse_unsafe_path,
)
from meho_backplane.connectors.kubernetes._wire_span import instrument_api_client
from meho_backplane.connectors.kubernetes.connector import KubernetesConnector
from meho_backplane.connectors.kubernetes.kubeconfig import (
    MAX_KUBECONFIG_BYTES,
    parse_kubeconfig_yaml,
)
from meho_backplane.connectors.kubernetes.wcp import WcpLoginError, _coerce_kube_config
from meho_backplane.connectors.loki.connector import LokiAnswerError, _mark_log_lines_complete
from meho_backplane.connectors.proxmox.connector import ProxmoxConnector, _node_status_list
from meho_backplane.connectors.proxmox.ops import (
    PATH_SEGMENT_PATTERN,
    ProxmoxAnswerError,
    ProxmoxPathError,
)
from meho_backplane.connectors.tempo.connector import TempoAnswerError, _mark_search_complete

_SECRET = "made-up-token-7f3a-must-not-show"


def _operator(tenant: str = "00000000-0000-0000-0000-0000000000a1") -> Operator:
    return Operator(
        sub=f"op-{tenant[-2:]}",
        name="Wave A Operator",
        email=None,
        raw_jwt="op.wave-a.jwt",
        tenant_id=UUID(tenant),
        tenant_role=TenantRole.OPERATOR,
    )


_TENANT_B = "00000000-0000-0000-0000-0000000000b2"


# ---------------------------------------------------------------------------
# Loki: log-line answers say whether they hit the limit
# ---------------------------------------------------------------------------


def _streams(*line_counts: int) -> dict[str, Any]:
    return {
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [
                {"stream": {"app": "api"}, "values": [["1", "line"]] * count}
                for count in line_counts
            ],
        },
    }


def test_loki_answer_with_limit_lines_is_not_complete() -> None:
    assert _mark_log_lines_complete(_streams(1, 1), 2)["complete"] is False


def test_loki_answer_under_limit_is_complete() -> None:
    assert _mark_log_lines_complete(_streams(1), 2)["complete"] is True


@pytest.mark.parametrize("limit", [None, True, "50", 0.5, 0, -5])
def test_loki_answer_without_usable_limit_uses_lokis_default_of_100(limit: Any) -> None:
    assert _mark_log_lines_complete(_streams(60, 40), limit)["complete"] is False
    assert _mark_log_lines_complete(_streams(99), limit)["complete"] is True


def test_loki_empty_answer_is_complete() -> None:
    assert _mark_log_lines_complete(_streams(), None)["complete"] is True


@pytest.mark.parametrize("result_type", ["vector", "matrix", "scalar"])
def test_loki_metric_answer_is_returned_unchanged(result_type: str) -> None:
    payload = {"status": "success", "data": {"resultType": result_type, "result": []}}
    assert _mark_log_lines_complete(payload, 1) == payload


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"status": "success"},
        {"data": []},
        {"data": {"result": []}},
        {"data": {"resultType": None}},
        {"data": {"resultType": "streams", "result": None}},
        {"data": {"resultType": "streams", "result": [{"values": None}]}},
        {"data": {"resultType": "streams", "result": ["not-a-stream"]}},
        {"data": {"resultType": "bogus", "result": []}},
        {"data": {"resultType": "vector", "result": None}},
        {"data": {"resultType": "matrix"}},
        [],
        None,
        "text",
        42,
    ],
)
def test_loki_answer_with_wrong_shape_raises(payload: Any) -> None:
    with pytest.raises(LokiAnswerError):
        _mark_log_lines_complete(payload, 10)


# ---------------------------------------------------------------------------
# Tempo: search answers say whether more traces may match
# ---------------------------------------------------------------------------


def _traces(count: int) -> list[dict[str, Any]]:
    return [{"traceID": f"t{i}"} for i in range(count)]


def test_tempo_search_with_limit_traces_is_not_complete() -> None:
    payload = {"traces": _traces(3), "metrics": {}}
    assert _mark_search_complete(payload, 3)["complete"] is False


def test_tempo_search_under_limit_is_complete() -> None:
    payload = {"traces": _traces(2), "metrics": {"completedJobs": 4, "totalJobs": 4}}
    assert _mark_search_complete(payload, 3)["complete"] is True


def test_tempo_search_default_limit_is_20() -> None:
    assert _mark_search_complete({"traces": _traces(20), "metrics": {}}, None)["complete"] is False
    assert _mark_search_complete({"traces": _traces(19), "metrics": {}}, None)["complete"] is True


def test_tempo_search_with_jobs_not_run_is_not_complete() -> None:
    payload = {"traces": _traces(1), "metrics": {"completedJobs": 3, "totalJobs": 5}}
    assert _mark_search_complete(payload, 20)["complete"] is False


def test_tempo_search_with_no_job_completed_is_not_complete() -> None:
    """Tempo leaves a zero ``completedJobs`` out of the answer."""
    assert _mark_search_complete({"metrics": {"totalJobs": 5}}, 20)["complete"] is False


@pytest.mark.parametrize("limit", [None, True, "5", 0, -5])
def test_tempo_search_without_usable_limit_uses_tempos_default_of_20(limit: Any) -> None:
    assert _mark_search_complete({"traces": _traces(20), "metrics": {}}, limit)["complete"] is False
    assert _mark_search_complete({"traces": _traces(5), "metrics": {}}, limit)["complete"] is True


def test_tempo_search_without_traces_key_is_an_empty_complete_answer() -> None:
    assert _mark_search_complete({"metrics": {}}, None)["complete"] is True


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"traces": []},
        {"metrics": None},
        {"metrics": {}, "traces": "t1"},
        {"metrics": {"completedJobs": True, "totalJobs": 5}},
        {"metrics": {"completedJobs": "5", "totalJobs": 5}},
        {"metrics": {"completedJobs": 5, "totalJobs": 5.5}},
        {"metrics": {"totalJobs": None}},
        [],
        None,
        "text",
    ],
)
def test_tempo_search_answer_with_wrong_shape_raises(payload: Any) -> None:
    with pytest.raises(TempoAnswerError):
        _mark_search_complete(payload, None)


# ---------------------------------------------------------------------------
# Proxmox: task status path parts and answer shape
# ---------------------------------------------------------------------------


def _proxmox_reader(answer: Any) -> Any:
    return SimpleNamespace(_get_json=AsyncMock(return_value=answer))


@pytest.mark.parametrize(
    ("node", "upid"),
    [
        ("pve1/qemu/100", "UPID:pve1:1:2:3:qmstart:100:root@pam:"),
        ("pve1", "UPID:x/../y"),
        (".", "UPID:pve1:1:2:3:qmstart:100:root@pam:"),
        ("pve1", ".."),
    ],
)
@pytest.mark.asyncio
async def test_proxmox_task_status_refuses_a_value_that_is_not_one_path_part(
    node: str, upid: str
) -> None:
    reader = _proxmox_reader({"data": {"status": "stopped"}})
    with pytest.raises(ProxmoxPathError):
        await ProxmoxConnector.task_status(
            reader,
            _operator(),
            SimpleNamespace(),
            {"node": node, "upid": upid},
        )
    reader._get_json.assert_not_awaited()


@pytest.mark.parametrize("answer", [{}, {"data": None}, {"data": {}}, {"data": {"status": 1}}, []])
@pytest.mark.asyncio
async def test_proxmox_task_status_answer_without_status_raises(answer: Any) -> None:
    with pytest.raises(ProxmoxAnswerError):
        await ProxmoxConnector.task_status(
            _proxmox_reader(answer),
            _operator(),
            SimpleNamespace(),
            {"node": "pve1", "upid": "UPID:pve1:1:2:3:qmstart:100:root@pam:"},
        )


@pytest.mark.asyncio
async def test_proxmox_task_status_reads_the_status() -> None:
    reader = _proxmox_reader({"data": {"status": "stopped", "exitstatus": "OK"}})
    result = await ProxmoxConnector.task_status(
        reader,
        _operator(),
        SimpleNamespace(),
        {"node": "pve1", "upid": "UPID:pve1:1:2:3:qmstart:100:root@pam:"},
    )
    assert result == {"status": "stopped", "exitstatus": "OK", "timed_out": False}
    path = reader._get_json.await_args.args[1]
    assert path == "/api2/json/nodes/pve1/tasks/UPID:pve1:1:2:3:qmstart:100:root@pam:/status"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"data": None},
        {"data": {"node": "pve1"}},
        None,
        {"data": [None]},
        {"data": ["junk"]},
        {"data": [{"node": "pve1", "status": "online"}, "junk"]},
        {"data": [{"status": "online"}]},
        {"data": [{"node": "", "status": "online"}]},
    ],
)
def test_proxmox_node_list_with_wrong_shape_is_unknown_not_partial(payload: Any) -> None:
    assert _node_status_list(payload) is None


def test_proxmox_node_list_reads_nodes() -> None:
    payload = {"data": [{"node": "pve1", "status": "online"}, {"node": "pve2"}]}
    assert _node_status_list(payload) == [
        {"node": "pve1", "status": "online"},
        {"node": "pve2", "status": None},
    ]


def test_proxmox_node_list_with_no_nodes_is_empty() -> None:
    assert _node_status_list({"data": []}) == []


@pytest.mark.parametrize(
    ("value", "allowed"),
    [
        ("pve1", True),
        ("UPID:pve1:1:2:3:qmstart:100:root@pam:", True),
        ("node.example", True),
        (".", False),
        ("..", False),
        ("a..b", False),
        ("pve1/qemu", False),
        ("/pve1", False),
        ("pve1\n", False),
    ],
)
def test_proxmox_task_status_schema_takes_one_path_part(value: str, allowed: bool) -> None:
    import re

    assert bool(re.search(PATH_SEGMENT_PATTERN, value)) is allowed


# ---------------------------------------------------------------------------
# Harbor: dot path parts, every page, quota page flag
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["", ".", ".."])
def test_harbor_fill_path_refuses_empty_and_dot_values(value: str) -> None:
    with pytest.raises(HarborPathValueError) as info:
        fill_path(_PROJECT_REPOSITORIES_PATH, {"project_name": encode_segment(value)})
    assert "'..'" in str(info.value)


@pytest.mark.parametrize("value", ["...", ".hidden", "a..b", "v1.2.3", "sha256:abc"])
def test_harbor_fill_path_keeps_other_values_inside_one_part(value: str) -> None:
    path = fill_path(_PROJECT_REPOSITORIES_PATH, {"project_name": encode_segment(value)})
    assert path.count("/") == _PROJECT_REPOSITORIES_PATH.count("/")


@pytest.mark.parametrize(
    "value",
    [
        "x/../../robots",
        "team/nginx",
        "a\\b",
        "%2e%2e",
        "%2E",
        "a%2Fb",
        "a%5cb",
        "a\r\nb",
        "a\x00b",
        "a\x7fb",
        "\t",
    ],
)
def test_harbor_single_part_name_that_is_not_one_part_is_refused(value: str) -> None:
    with pytest.raises(HarborPathValueError):
        encode_segment(value)


@pytest.mark.parametrize("value", ["team/nginx", "a/b/c", "nginx", "lib.x/app-1"])
def test_harbor_repository_name_may_hold_slashes(value: str) -> None:
    assert "/" not in encode_segment(value, nested=True)


@pytest.mark.parametrize(
    "value",
    ["", "/", "team/", "/nginx", "team//nginx", "team/../nginx", "team/./nginx", "..", "a/%2e%2e"],
)
def test_harbor_repository_name_with_empty_or_dot_part_is_refused(value: str) -> None:
    with pytest.raises(HarborPathValueError):
        encode_segment(value, nested=True)


class _HarborPages:
    """Stand-in for ``HarborConnector._get_json``: answers pages from a list."""

    def __init__(self, pages: list[Any]) -> None:
        self.pages = pages
        self.calls: list[tuple[Operator, str, dict[str, Any] | None]] = []

    async def _get_json(
        self, target: Any, path: str, *, operator: Operator, params: dict[str, Any] | None = None
    ) -> Any:
        del target
        self.calls.append((operator, path, params))
        return self.pages[len(self.calls) - 1]


@pytest.mark.asyncio
async def test_harbor_repository_list_with_dot_project_sends_nothing() -> None:
    reader: Any = _HarborPages([[]])
    with pytest.raises(HarborPathValueError):
        await harbor_repository_list_impl(
            reader,
            _operator(),
            SimpleNamespace(),
            {"project_name": ".."},
        )
    assert reader.calls == []


@pytest.mark.asyncio
async def test_harbor_list_without_page_reads_every_page() -> None:
    reader: Any = _HarborPages([[{"id": i} for i in range(100)], [{"id": 100}]])
    rows = await _list_rows(reader, _operator(), SimpleNamespace(), "/p", {"q": "name=~a"})
    assert [row["id"] for row in rows] == list(range(101))
    assert [call[2] for call in reader.calls] == [
        {"q": "name=~a", "page": 1, "page_size": 100},
        {"q": "name=~a", "page": 2, "page_size": 100},
    ]


@pytest.mark.asyncio
async def test_harbor_list_page_size_over_harbors_max_still_reads_on() -> None:
    reader: Any = _HarborPages([[{"id": i} for i in range(100)], []])
    rows = await _list_rows(reader, _operator(), SimpleNamespace(), "/p", {"page_size": 500})
    assert len(rows) == 100
    assert len(reader.calls) == 2


@pytest.mark.parametrize("page_size", [True, -5, 0, "10", 101])
@pytest.mark.asyncio
async def test_harbor_list_with_unusable_page_size_asks_for_100(page_size: Any) -> None:
    reader: Any = _HarborPages([[]])
    await _list_rows(reader, _operator(), SimpleNamespace(), "/p", {"page_size": page_size})
    assert reader.calls[0][2] == {"page": 1, "page_size": 100}


@pytest.mark.asyncio
async def test_harbor_list_same_page_twice_raises() -> None:
    """A server that ignores ``page`` would answer page 1 fifty times."""
    full = [{"id": i} for i in range(100)]
    with pytest.raises(HarborListError, match="same page"):
        await _list_rows(
            cast(Any, _HarborPages([full, list(full)])), _operator(), SimpleNamespace(), "/p", None
        )


@pytest.mark.asyncio
async def test_harbor_list_with_page_reads_only_that_page() -> None:
    reader: Any = _HarborPages([[{"id": 1}] * 10])
    rows = await _list_rows(
        reader,
        _operator(),
        SimpleNamespace(),
        "/p",
        {"page": 3, "page_size": 10},
    )
    assert len(rows) == 10
    assert reader.calls[0][2] == {"page": 3, "page_size": 10}


@pytest.mark.parametrize(
    "answer", [{}, None, {"errors": [{"code": "x"}]}, "text", [None], [{"id": 1}, "junk"]]
)
@pytest.mark.parametrize("query", [None, {"page": 1}])
@pytest.mark.asyncio
async def test_harbor_list_answer_that_is_not_a_list_raises(
    answer: Any, query: dict[str, Any] | None
) -> None:
    with pytest.raises(HarborListError):
        await _list_rows(
            cast(Any, _HarborPages([answer])), _operator(), SimpleNamespace(), "/p", query
        )


@pytest.mark.asyncio
async def test_harbor_list_over_the_page_limit_raises_instead_of_returning_a_part() -> None:
    pages = [[{"id": page * 100 + i} for i in range(100)] for page in range(51)]
    with pytest.raises(HarborListError, match="more than 5000 rows"):
        await _list_rows(cast(Any, _HarborPages(pages)), _operator(), SimpleNamespace(), "/p", None)


@pytest.mark.asyncio
async def test_harbor_list_pages_go_out_with_each_callers_own_login() -> None:
    """Two tenants read the same target: every page carries the caller's operator."""
    pages = [[{"id": i} for i in range(100)], []]
    seen: list[Operator] = []
    for operator in (_operator(), _operator(_TENANT_B)):
        reader: Any = _HarborPages(pages)
        await _list_rows(reader, operator, SimpleNamespace(), "/p", None)
        assert [call[0] for call in reader.calls] == [operator, operator]
        seen.append(reader.calls[0][0])
    assert seen[0].tenant_id != seen[1].tenant_id
    assert seen[0].sub != seen[1].sub


def _quota_reader(answer: Any) -> Any:
    return SimpleNamespace(_get_json=AsyncMock(return_value=answer))


@pytest.mark.asyncio
async def test_harbor_quota_full_page_is_not_complete() -> None:
    quotas = [{"id": i, "ref": {}, "hard": {}, "used": {}} for i in range(5)]
    result = await HarborConnector.quota_list(
        _quota_reader(quotas),
        _operator(),
        SimpleNamespace(),
        {"page_size": 5},
    )
    assert result["complete"] is False
    assert len(result["quotas"]) == 5


@pytest.mark.parametrize(
    "answer", [{}, None, {"quotas": []}, [None], [{"id": 1}, "junk"], ["junk"]]
)
@pytest.mark.asyncio
async def test_harbor_quota_answer_that_is_not_a_list_of_objects_raises(answer: Any) -> None:
    with pytest.raises(HarborListError):
        await HarborConnector.quota_list(_quota_reader(answer), _operator(), SimpleNamespace(), {})


@pytest.mark.parametrize(
    ("page", "page_size", "sent"),
    [
        (None, 500, (1, 50)),
        (True, True, (1, 50)),
        (-1, -5, (1, 50)),
        ("2", "10", (1, 50)),
        (2, 100, (2, 100)),
    ],
)
@pytest.mark.asyncio
async def test_harbor_quota_page_values_out_of_bounds_are_not_sent(
    page: Any, page_size: Any, sent: tuple[int, int]
) -> None:
    reader = _quota_reader([])
    result = await HarborConnector.quota_list(
        reader, _operator(), SimpleNamespace(), {"page": page, "page_size": page_size}
    )
    query = reader._get_json.await_args.kwargs["params"]
    assert (query["page"], query["page_size"]) == sent
    assert result == {"complete": True, "quotas": []}


def test_harbor_list_page_size_schema_is_bounded() -> None:
    for op in HARBOR_TYPED_OPS:
        page_size = op.parameter_schema.get("properties", {}).get("page_size")
        if page_size is not None:
            assert (page_size["minimum"], page_size["maximum"]) == (1, 100), op.op_id


# ---------------------------------------------------------------------------
# Kubernetes: dot path parts, kubeconfig parse text, event list flag
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/..",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/.",
        "https://k8s.test.invalid:6443/api/v1/namespaces/../pods",
        "https://k8s.test.invalid/k8s/clusters/c-1/api/v1/namespaces/ns/pods/../exec",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/",
        "https://k8s.test.invalid:6443/api/v1/namespaces//secrets/x",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/%2E%2E",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/%2e",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/a%2Fb",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/a%5cb",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/a%252eb",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/a%00b",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/a%0Ab",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/a%7Fb",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/a\\b",
        "https://k8s.test.invalid:6443",
    ],
)
@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_k8s_url_with_unsafe_part_is_refused(url: str, method: str) -> None:
    with pytest.raises(KubernetesPathValueError):
        refuse_unsafe_path(url, method)


@pytest.mark.parametrize(
    "url",
    [
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/tls.crt",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/...",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/pods?labelSelector=a.b",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/pods/p:8080/proxy/stats/summary",
    ],
)
@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_k8s_url_with_safe_parts_passes(url: str, method: str) -> None:
    refuse_unsafe_path(url, method)


@pytest.mark.parametrize(
    "path", ["/api/", "/api/v1/", "/apis/", "/apis/apps/", "/apis/apps/v1/", "/version/", "/logs/"]
)
def test_k8s_api_list_get_may_end_with_a_slash(path: str) -> None:
    refuse_unsafe_path(f"https://k8s.test.invalid:6443{path}", "GET")
    with pytest.raises(KubernetesPathValueError):
        refuse_unsafe_path(f"https://k8s.test.invalid:6443{path}", "DELETE")
    with pytest.raises(KubernetesPathValueError):
        refuse_unsafe_path(f"https://k8s.test.invalid:6443{path}")


@pytest.mark.parametrize(
    "path", ["/api/v1/namespaces/", "/apis/apps/v1/deployments/", "/version/x/", "/other/"]
)
def test_k8s_object_path_ending_with_a_slash_is_refused_also_for_get(path: str) -> None:
    with pytest.raises(KubernetesPathValueError):
        refuse_unsafe_path(f"https://k8s.test.invalid:6443{path}", "GET")


def _instrumented_api_client() -> tuple[k8s_client.ApiClient, AsyncMock]:
    configuration = k8s_client.Configuration(host="https://k8s.test.invalid:6443")
    api_client = k8s_client.ApiClient(configuration=configuration)
    sent = AsyncMock()
    api_client.rest_client.request = sent  # type: ignore[method-assign]
    return instrument_api_client(api_client), sent


@pytest.mark.parametrize(
    ("name", "namespace"),
    [
        ("..", "ns"),
        (".", "ns"),
        ("", "ns"),
        ("x", ""),
        ("%2e%2e", "ns"),
        ("a/b", "ns"),
        ("a\nb", "ns"),
    ],
)
@pytest.mark.asyncio
async def test_k8s_secret_delete_with_unsafe_name_sends_nothing(name: str, namespace: str) -> None:
    """``name='..'`` or ``name=''`` would otherwise reach DELETE on another path."""
    api_client, sent = _instrumented_api_client()
    with pytest.raises(KubernetesPathValueError):
        await k8s_client.CoreV1Api(api_client).delete_namespaced_secret(
            name=name, namespace=namespace
        )
    sent.assert_not_awaited()
    await api_client.close()


@pytest.mark.asyncio
async def test_k8s_secret_delete_with_a_real_name_is_sent() -> None:
    api_client, sent = _instrumented_api_client()
    sent.return_value = MagicMock(status=200, data=b"{}", getheader=lambda *_a: None)
    with contextlib.suppress(Exception):  # only what went out matters here
        await k8s_client.CoreV1Api(api_client).delete_namespaced_secret(
            name="tls.crt", namespace="ns"
        )
    assert sent.await_args.args[1].endswith("/api/v1/namespaces/ns/secrets/tls.crt")
    await api_client.close()


@pytest.mark.asyncio
async def test_k8s_custom_object_with_dot_plural_sends_nothing() -> None:
    api_client, sent = _instrumented_api_client()
    with pytest.raises(KubernetesPathValueError):
        await k8s_client.CustomObjectsApi(api_client).get_namespaced_custom_object(
            group="example.test", version="v1", namespace="ns", plural="..", name="x"
        )
    sent.assert_not_awaited()
    await api_client.close()


@pytest.mark.asyncio
async def test_k8s_exec_client_with_dot_name_sends_nothing() -> None:
    original = AsyncMock()
    ws_client = guard_ws_api_client(SimpleNamespace(request=original))
    with pytest.raises(KubernetesPathValueError):
        await ws_client.request("GET", "https://k8s.test.invalid/api/v1/namespaces/ns/pods/../exec")
    original.assert_not_awaited()
    await ws_client.request("GET", "https://k8s.test.invalid/api/v1/namespaces/ns/pods/p/exec")
    original.assert_awaited_once()


def _assert_no_secret(error: BaseException) -> None:
    """No error in the chain repeats the secret, and none is the parser's own error."""
    seen: BaseException | None = error
    while seen is not None:
        assert _SECRET not in str(seen)
        assert _SECRET not in repr(seen)
        assert not isinstance(seen, yaml.YAMLError)
        assert seen.__cause__ is None
        seen = seen.__context__


def _parse_with_wcp(text: str) -> None:
    _coerce_kube_config(text)


@pytest.mark.parametrize(
    ("parse", "error_type"), [(parse_kubeconfig_yaml, ValueError), (_parse_with_wcp, WcpLoginError)]
)
def test_kubeconfig_parse_error_does_not_repeat_the_yaml_text(parse: Any, error_type: type) -> None:
    broken = f"users:\n- name: u\n  user:\n    token: [{_SECRET}\n"
    with pytest.raises(error_type) as info:
        parse(broken)
    _assert_no_secret(info.value)
    assert "line" in str(info.value)
    with pytest.raises(yaml.YAMLError, match=_SECRET):
        yaml.safe_load(broken)


@pytest.mark.parametrize(
    ("parse", "error_type"), [(parse_kubeconfig_yaml, ValueError), (_parse_with_wcp, WcpLoginError)]
)
@pytest.mark.parametrize("tag", ["!!int", "!!float", "!!timestamp", "!!bool", "!!binary"])
def test_kubeconfig_value_its_tag_cannot_read_does_not_repeat_the_value(
    parse: Any, error_type: type, tag: str
) -> None:
    """``!!int <text>`` makes Python's ``int`` raise a ``ValueError`` that quotes the text."""
    with pytest.raises(error_type) as info:
        parse(f"users:\n- name: u\n  user:\n    token: {tag} {_SECRET}\n")
    _assert_no_secret(info.value)


@pytest.mark.parametrize(
    ("parse", "error_type"), [(parse_kubeconfig_yaml, ValueError), (_parse_with_wcp, WcpLoginError)]
)
def test_kubeconfig_with_aliases_is_refused(parse: Any, error_type: type) -> None:
    nested = "a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\nusers: [*c, *c]\n"
    with pytest.raises(error_type, match="aliases"):
        parse(nested)


@pytest.mark.parametrize(
    ("parse", "error_type"), [(parse_kubeconfig_yaml, ValueError), (_parse_with_wcp, WcpLoginError)]
)
def test_kubeconfig_larger_than_the_cap_is_refused(parse: Any, error_type: type) -> None:
    with pytest.raises(error_type, match="larger than"):
        parse("users: []\n" + "#" * MAX_KUBECONFIG_BYTES)


def test_kubeconfig_that_is_valid_still_parses() -> None:
    parsed = parse_kubeconfig_yaml("apiVersion: v1\nusers:\n- name: u\n  user: {token: t}\n")
    assert parsed["users"][0]["user"] == {"token": "t"}
    assert _coerce_kube_config("apiVersion: v1\nclusters: []\n") == {
        "apiVersion": "v1",
        "clusters": [],
    }


@pytest.mark.parametrize(("token", "complete"), [("next-page", False), (None, True), ("", True)])
@pytest.mark.asyncio
async def test_k8s_event_list_says_when_events_were_left_unread(
    token: str | None, complete: bool
) -> None:
    connector = KubernetesConnector(kubeconfig_loader=AsyncMock())
    connector._get_api_client = AsyncMock(return_value=MagicMock())  # type: ignore[method-assign]
    answer = SimpleNamespace(items=[], metadata=SimpleNamespace(_continue=token))
    with patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1:
        core_v1.return_value.list_namespaced_event = AsyncMock(return_value=answer)
        result = await connector.k8s_event_list(_operator(), SimpleNamespace(), {"namespace": "ns"})
    assert result == {"rows": [], "total": 0, "complete": complete}


def _event(name: str, seconds_ago: int) -> k8s_client.CoreV1Event:
    from datetime import UTC, datetime, timedelta

    seen = datetime.now(UTC) - timedelta(seconds=seconds_ago)
    return k8s_client.CoreV1Event(
        metadata=k8s_client.V1ObjectMeta(name=name, namespace="ns"),
        involved_object=k8s_client.V1ObjectReference(kind="Pod", name="p", namespace="ns"),
        last_timestamp=seen,
        first_timestamp=seen,
    )


@pytest.mark.parametrize(
    ("count", "limit", "complete"), [(120, 50, False), (50, 50, True), (3, 50, True)]
)
@pytest.mark.asyncio
async def test_k8s_event_list_cut_by_limit_is_not_complete(
    count: int, limit: int, complete: bool
) -> None:
    """With no continue token, rows the caller's ``limit`` leaves out still count."""
    connector = KubernetesConnector(kubeconfig_loader=AsyncMock())
    connector._get_api_client = AsyncMock(return_value=MagicMock())  # type: ignore[method-assign]
    events = [_event(f"e{i}", i) for i in range(count)]
    answer = SimpleNamespace(items=events, metadata=SimpleNamespace(_continue=None))
    with patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1:
        core_v1.return_value.list_namespaced_event = AsyncMock(return_value=answer)
        result = await connector.k8s_event_list(
            _operator(), SimpleNamespace(), {"namespace": "ns", "limit": limit}
        )
    assert result["total"] == min(count, limit)
    assert result["complete"] is complete
    assert result["rows"][0]["name"] == "e0"


# ---------------------------------------------------------------------------
# Keycloak: list answers, membership pages, list flags
# ---------------------------------------------------------------------------


class _KeycloakPages:
    """Stand-in for ``KeycloakConnector._get_admin_list``: answers pages from a list."""

    def __init__(self, pages: list[list[Any]]) -> None:
        self.pages = pages
        self.calls: list[tuple[Operator, dict[str, Any] | None]] = []

    async def _get_admin_list(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        strict: bool = True,
    ) -> list[Any]:
        del target, path, strict
        self.calls.append((operator, params))
        return self.pages[len(self.calls) - 1]


async def _in_group(reader: Any, operator: Operator | None = None) -> bool:
    return await KeycloakConnector._user_in_group(
        reader,
        SimpleNamespace(),
        "managed",
        "11111111-1111-1111-1111-111111111111",
        "group-x",
        operator=operator or _operator(),
    )


def _groups(prefix: str, count: int) -> list[dict[str, str]]:
    return [{"id": f"{prefix}-{i}"} for i in range(count)]


@pytest.mark.asyncio
async def test_keycloak_membership_found_on_the_second_page() -> None:
    """A remove must not be skipped when the group is past the first 100."""
    reader: Any = _KeycloakPages([_groups("a", 100), [*_groups("b", 3), {"id": "group-x"}]])
    assert await _in_group(reader) is True
    assert [call[1] for call in reader.calls] == [
        {"first": "0", "max": "100"},
        {"first": "100", "max": "100"},
    ]


@pytest.mark.asyncio
async def test_keycloak_membership_not_found_after_the_last_page() -> None:
    reader: Any = _KeycloakPages([_groups("a", 100), []])
    assert await _in_group(reader) is False


@pytest.mark.asyncio
async def test_keycloak_membership_same_page_twice_raises() -> None:
    """A server that ignores first/max would loop on page 1; the check stops."""
    page = _groups("a", 100)
    with pytest.raises(ValueError, match="same page"):
        await _in_group(_KeycloakPages([page, list(page)]))


@pytest.mark.asyncio
async def test_keycloak_membership_over_the_page_limit_raises() -> None:
    pages = [_groups(f"p{n}", 100) for n in range(50)]
    with pytest.raises(ValueError, match="more than 5000 groups"):
        await _in_group(_KeycloakPages(pages))


@pytest.mark.parametrize("bad_row", [None, {}, {"id": None}, {"id": ""}, {"id": 7}, "group-x"])
@pytest.mark.parametrize("on_later_page", [False, True])
@pytest.mark.asyncio
async def test_keycloak_membership_row_without_group_id_raises(
    bad_row: Any, on_later_page: bool
) -> None:
    """A row MEHO cannot read may be the group: a remove must not answer "unchanged"."""
    page = [*_groups("b", 3), bad_row]
    pages = [_groups("a", 100), page] if on_later_page else [page]
    with pytest.raises(ValueError, match="no group ID"):
        await _in_group(_KeycloakPages(pages))


@pytest.mark.asyncio
async def test_keycloak_membership_pages_go_out_with_each_callers_own_login() -> None:
    seen: list[Operator] = []
    for operator in (_operator(), _operator(_TENANT_B)):
        reader: Any = _KeycloakPages([_groups("a", 100), []])
        await _in_group(reader, operator)
        assert [call[0] for call in reader.calls] == [operator, operator]
        seen.append(reader.calls[0][0])
    assert seen[0].tenant_id != seen[1].tenant_id


@pytest.mark.asyncio
async def test_keycloak_admin_list_answer_that_is_not_a_list_raises() -> None:
    response = MagicMock()
    response.json.return_value = {"error": "unknown_error"}
    http = SimpleNamespace(request=AsyncMock(return_value=response))
    connector: Any = SimpleNamespace(
        _realm_checks=SimpleNamespace(ensure=AsyncMock()),
        _http_client=AsyncMock(return_value=http),
        auth_headers=AsyncMock(return_value={}),
    )
    connector._fetch_admin_list = lambda *a, **k: KeycloakConnector._fetch_admin_list(
        connector,
        *a,
        **k,
    )
    with pytest.raises(ValueError, match="expected a JSON array"):
        await KeycloakConnector._get_admin_list(
            connector,
            SimpleNamespace(),
            "/admin/realms/managed/users",
            operator=_operator(),
        )


async def _capped(pages: list[list[Any]], max_results: Any, default_max: int | None) -> Any:
    reader: Any = _KeycloakPages(pages)
    result = await _capped_rows(
        reader,
        SimpleNamespace(),
        "/admin/realms/managed/users",
        operator=_operator(),
        query={"username": "a"},
        max_results=max_results,
        default_max=default_max,
    )
    return result, reader.calls[0][1]


@pytest.mark.asyncio
async def test_keycloak_list_with_more_rows_than_max_is_not_complete() -> None:
    result, sent = await _capped([_groups("u", 4)], 3, 100)
    assert sent == {"username": "a", "max": 4}
    assert result["complete"] is False
    assert result["total"] == 3
    assert len(result["rows"]) == 3


@pytest.mark.asyncio
async def test_keycloak_list_with_max_rows_exactly_is_complete() -> None:
    result, _ = await _capped([_groups("u", 3)], 3, 100)
    assert result["complete"] is True
    assert result["total"] == 3


@pytest.mark.parametrize("max_results", [None, 0, -5, True, "10", 1001, 1_000_000_000])
@pytest.mark.asyncio
async def test_keycloak_list_without_usable_max_uses_the_default(max_results: Any) -> None:
    result, sent = await _capped([_groups("u", 101)], max_results, 100)
    assert sent["max"] == 101
    assert result["complete"] is False
    assert result["total"] == 100


@pytest.mark.asyncio
async def test_keycloak_list_with_the_largest_max_is_sent() -> None:
    _, sent = await _capped([[]], 1000, 100)
    assert sent["max"] == 1001


def test_keycloak_list_max_schema_is_bounded() -> None:
    from meho_backplane.connectors.keycloak.ops_read import READ_OPS

    bounded = [
        op.op_id
        for op in READ_OPS
        if (prop := op.parameter_schema.get("properties", {}).get("max")) is not None
        and (prop["minimum"], prop["maximum"]) == (1, 1000)
    ]
    assert len(bounded) == 4


@pytest.mark.asyncio
async def test_keycloak_unpaged_list_without_max_sends_no_max_and_is_complete() -> None:
    result, sent = await _capped([_groups("c", 250)], None, None)
    assert sent == {"username": "a"}
    assert result["complete"] is True
    assert result["total"] == 250


@pytest.mark.asyncio
async def test_keycloak_list_rows_are_scrubbed() -> None:
    row = {"id": "u", "credentials": [{"type": "password", "value": _SECRET}]}
    result, _ = await _capped([[row]], None, 100)
    assert _SECRET not in repr(result)
