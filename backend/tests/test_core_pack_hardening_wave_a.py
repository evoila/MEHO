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
* a ``.`` or ``..`` value for a URL path part is refused before a request
  is sent;
* a kubeconfig parse error does not repeat the YAML text, which can hold
  a token;
* each page of a multi-page read goes out with the caller's own login,
  also when callers of two tenants read the same target.
"""

from __future__ import annotations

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
    refuse_dot_segments,
)
from meho_backplane.connectors.kubernetes._wire_span import instrument_api_client
from meho_backplane.connectors.kubernetes.connector import KubernetesConnector
from meho_backplane.connectors.kubernetes.kubeconfig import parse_kubeconfig_yaml
from meho_backplane.connectors.loki.connector import LokiAnswerError, _mark_log_lines_complete
from meho_backplane.connectors.proxmox.connector import ProxmoxConnector, _node_status_list
from meho_backplane.connectors.proxmox.ops import ProxmoxAnswerError, ProxmoxPathError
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


@pytest.mark.parametrize("limit", [None, True, "50", 0.5])
def test_loki_answer_without_usable_limit_uses_lokis_default_of_100(limit: Any) -> None:
    assert _mark_log_lines_complete(_streams(60, 40), limit)["complete"] is False
    assert _mark_log_lines_complete(_streams(99), limit)["complete"] is True


def test_loki_empty_answer_is_complete() -> None:
    assert _mark_log_lines_complete(_streams(), None)["complete"] is True


def test_loki_metric_answer_is_returned_unchanged() -> None:
    payload = {"status": "success", "data": {"resultType": "vector", "result": []}}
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
    ],
)
def test_loki_answer_with_wrong_shape_raises(payload: dict[str, Any]) -> None:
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


def test_tempo_search_without_traces_key_is_an_empty_complete_answer() -> None:
    assert _mark_search_complete({"metrics": {}}, None)["complete"] is True


@pytest.mark.parametrize(
    "payload",
    [{}, {"traces": []}, {"metrics": None}, {"metrics": {}, "traces": "t1"}],
)
def test_tempo_search_answer_with_wrong_shape_raises(payload: dict[str, Any]) -> None:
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


@pytest.mark.parametrize("payload", [{}, {"data": None}, {"data": {"node": "pve1"}}, None])
def test_proxmox_node_list_with_wrong_shape_is_unknown_not_empty(payload: Any) -> None:
    assert _node_status_list(payload) is None


def test_proxmox_node_list_reads_nodes() -> None:
    payload = {"data": [{"node": "pve1", "status": "online"}, "junk"]}
    assert _node_status_list(payload) == [{"node": "pve1", "status": "online"}]


# ---------------------------------------------------------------------------
# Harbor: dot path parts, every page, quota page flag
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["", ".", ".."])
def test_harbor_fill_path_refuses_empty_and_dot_values(value: str) -> None:
    with pytest.raises(HarborPathValueError) as info:
        fill_path(_PROJECT_REPOSITORIES_PATH, {"project_name": encode_segment(value)})
    assert "'..'" in str(info.value)


@pytest.mark.parametrize("value", ["...", ".hidden", "a..b", "%2e%2e", "team/nginx"])
def test_harbor_fill_path_keeps_other_values_inside_one_part(value: str) -> None:
    path = fill_path(_PROJECT_REPOSITORIES_PATH, {"project_name": encode_segment(value)})
    assert path.count("/") == _PROJECT_REPOSITORIES_PATH.count("/")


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


@pytest.mark.parametrize("answer", [{}, None, {"errors": [{"code": "x"}]}, "text"])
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
    full = [{"id": 1}] * 100
    with pytest.raises(HarborListError, match="more than 5000 rows"):
        await _list_rows(
            cast(Any, _HarborPages([full] * 51)), _operator(), SimpleNamespace(), "/p", None
        )


@pytest.mark.asyncio
async def test_harbor_list_pages_go_out_with_each_callers_own_login() -> None:
    """Two tenants read the same target: every page carries the caller's operator."""
    pages = [[{"id": i} for i in range(100)], []]
    for operator in (_operator(), _operator(_TENANT_B)):
        reader: Any = _HarborPages(pages)
        await _list_rows(reader, operator, SimpleNamespace(), "/p", None)
        assert [call[0] for call in reader.calls] == [operator, operator]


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


@pytest.mark.parametrize("answer", [{}, None, {"quotas": []}])
@pytest.mark.asyncio
async def test_harbor_quota_answer_that_is_not_a_list_raises(answer: Any) -> None:
    with pytest.raises(HarborListError):
        await HarborConnector.quota_list(_quota_reader(answer), _operator(), SimpleNamespace(), {})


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
    ],
)
def test_k8s_url_with_dot_part_is_refused(url: str) -> None:
    with pytest.raises(KubernetesPathValueError):
        refuse_dot_segments(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/tls.crt",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/...",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/secrets/%2E%2E",
        "https://k8s.test.invalid:6443/api/v1/namespaces/ns/pods?labelSelector=a.b",
    ],
)
def test_k8s_url_without_dot_part_passes(url: str) -> None:
    refuse_dot_segments(url)


def _instrumented_api_client() -> tuple[k8s_client.ApiClient, AsyncMock]:
    configuration = k8s_client.Configuration(host="https://k8s.test.invalid:6443")
    api_client = k8s_client.ApiClient(configuration=configuration)
    sent = AsyncMock()
    api_client.rest_client.request = sent  # type: ignore[method-assign]
    return instrument_api_client(api_client), sent


@pytest.mark.parametrize("name", ["..", "."])
@pytest.mark.asyncio
async def test_k8s_secret_delete_with_dot_name_sends_nothing(name: str) -> None:
    """``name='..'`` would otherwise reach DELETE on the namespace itself."""
    api_client, sent = _instrumented_api_client()
    with pytest.raises(KubernetesPathValueError):
        await k8s_client.CoreV1Api(api_client).delete_namespaced_secret(name=name, namespace="ns")
    sent.assert_not_awaited()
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


def test_kubeconfig_parse_error_does_not_repeat_the_yaml_text() -> None:
    broken = f"users:\n- name: u\n  user:\n    token: {_SECRET}\n  bad: [unclosed\n"
    with pytest.raises(ValueError) as info:
        parse_kubeconfig_yaml(broken)
    assert _SECRET not in str(info.value)
    assert _SECRET not in repr(info.value)
    assert "line" in str(info.value)
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__ is True
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(broken)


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


@pytest.mark.asyncio
async def test_keycloak_membership_pages_go_out_with_each_callers_own_login() -> None:
    for operator in (_operator(), _operator(_TENANT_B)):
        reader: Any = _KeycloakPages([_groups("a", 100), []])
        await _in_group(reader, operator)
        assert [call[0] for call in reader.calls] == [operator, operator]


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


@pytest.mark.parametrize("max_results", [None, 0, -5, True, "10"])
@pytest.mark.asyncio
async def test_keycloak_list_without_usable_max_uses_the_default(max_results: Any) -> None:
    result, sent = await _capped([_groups("u", 101)], max_results, 100)
    assert sent["max"] == 101
    assert result["complete"] is False
    assert result["total"] == 100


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
