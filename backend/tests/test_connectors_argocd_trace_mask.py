# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The flight recorder stores Argo CD answers with the free-form source values masked.

Two layers are pinned here:

* the connector hook ``ArgoCdConnector.trace_response_body`` alone, with no
  event loop and no HTTP;
* real ``argocd.app.get``, ``argocd.app.list`` and ``argocd.app.diff``
  dispatches with the recorder on, against a respx-mocked argocd-server: the
  stored trace and the agent copy of it hold the Application's source, but
  not its Helm values or Helm parameter values. The caller's answer stays
  as Argo CD sent it.
"""

from __future__ import annotations

import base64
import copy
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from uuid import UUID

import httpx
import pytest
import respx
from sqlalchemy import select

import meho_backplane.connectors.argocd  # noqa: F401 -- import for registry side-effects
import meho_backplane.flight_recorder.agent_read as agent_read_mod
import meho_backplane.operations.result_query as result_query_core
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.argocd import ArgoCdConnector
from meho_backplane.connectors.argocd.session import ArgoCdTargetLike
from meho_backplane.connectors.argocd.trace_mask import LEFT_OUT, TRACE_BODY_WITHHELD
from meho_backplane.connectors.result_handle_store import ResultHandleStore
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import DispatchTrace, DispatchTraceSpan, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.flight_recorder import capture
from meho_backplane.flight_recorder._capture_util import MAX_SPAN_BODY_BYTES
from meho_backplane.flight_recorder.agent_read import AGENT_TRACE_HANDLE_EXTRA_KEY
from meho_backplane.flight_recorder.config import reset_flight_recorder_config_cache_for_testing
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.operations.result_query import read_result_window
from meho_backplane.redaction.flight_recorder.verdict import BODY_OMITTED_MARKER
from meho_backplane.settings import get_settings

_CONNECTOR_ID = "argocd-api-3.x"
_TARGET_NAME = "argocd-trace-mask"
_ARGOCD_HOST = "argocd-trace-mask.test.invalid"
_ARGOCD_BASE_URL = f"https://{_ARGOCD_HOST}"
_APP_NAME = "guestbook"

_MADE_UP_HELM_VALUE = "zz-made-up-helm-11"
_MADE_UP_PARAM_VALUE = "zz-made-up-param-22"
_MADE_UP_PLUGIN_ENV = "zz-made-up-plugin-env-33"
_MADE_UP_PLUGIN_PARAM = "zz-made-up-plugin-param-44"
_MADE_UP_PATCH = "zz-made-up-kustomize-patch-55"
_MADE_UP_EXT_VAR = "zz-made-up-jsonnet-66"
_MADE_UP_VALUES_OBJECT = "zz-made-up-values-object-77"

_ALL_MADE_UP = (
    _MADE_UP_HELM_VALUE,
    _MADE_UP_PARAM_VALUE,
    _MADE_UP_PLUGIN_ENV,
    _MADE_UP_PLUGIN_PARAM,
    _MADE_UP_PATCH,
    _MADE_UP_EXT_VAR,
    _MADE_UP_VALUES_OBJECT,
)

_HELM_SOURCE: dict[str, Any] = {
    "repoURL": "https://charts.example.test",
    "chart": "guestbook",
    "targetRevision": "1.2.3",
    "helm": {
        "releaseName": "guestbook",
        "valueFiles": ["values-prod.yaml"],
        "values": f"db:\n  pass: {_MADE_UP_HELM_VALUE}\n",
        "parameters": [{"name": "db.pass", "value": _MADE_UP_PARAM_VALUE}],
    },
}

_APPLICATION: dict[str, Any] = {
    "metadata": {"name": _APP_NAME, "namespace": "argocd"},
    "spec": {
        "project": "default",
        "source": _HELM_SOURCE,
        "destination": {"server": "https://kubernetes.default.svc", "namespace": "guestbook"},
    },
    "status": {
        "sync": {"status": "Synced", "comparedTo": {"source": _HELM_SOURCE}},
        "health": {"status": "Healthy"},
        "history": [{"id": 1, "revision": "1.2.3", "source": _HELM_SOURCE}],
    },
}


def _stub_loader(_target: ArgoCdTargetLike, _operator: Operator) -> Any:
    async def _load() -> dict[str, str]:
        return {"token": "argocd-trace-mask-token"}

    return _load()


def _hook(answer: Any) -> Any:
    connector = ArgoCdConnector(credentials_loader=_stub_loader)
    return connector.trace_response_body(httpx.Response(200, json=answer))


def _filtered(response: httpx.Response) -> Any:
    """What the recorder stores of *response*: the hook, then the shared filter."""
    response.request = httpx.Request("GET", f"{_ARGOCD_BASE_URL}/api/v1/applications")
    connector = ArgoCdConnector(credentials_loader=_stub_loader)
    op = capture._OpContext(
        op_id="argocd.app.get",
        connector_id=_CONNECTOR_ID,
        impl_id="argocd-api",
        product="argocd",
        tags=(),
        body_paths=(),
        delete_shaped_patterns=(),
    )
    token = capture._op_context_var.set(op)
    try:
        redaction, _url, _truncated = capture._redact_vendor_call(
            method="GET",
            request_headers={},
            response=response,
            request_body=None,
            request_content_type=None,
            response_body=connector.trace_response_body(response),
        )
    finally:
        capture._op_context_var.reset(token)
    return redaction


# ---------------------------------------------------------------------------
# The hook alone
# ---------------------------------------------------------------------------


def test_the_trace_hook_masks_helm_values_and_parameter_values() -> None:
    recorded = _hook(copy.deepcopy(_APPLICATION))

    text = json.dumps(recorded)
    assert _MADE_UP_HELM_VALUE not in text
    assert _MADE_UP_PARAM_VALUE not in text
    helm = recorded["spec"]["source"]["helm"]
    assert helm["values"] == LEFT_OUT
    assert helm["parameters"] == [{"name": "db.pass", "value": LEFT_OUT}]
    assert helm["releaseName"] == "guestbook"
    assert helm["valueFiles"] == ["values-prod.yaml"]
    assert recorded["spec"]["source"]["chart"] == "guestbook"
    assert recorded["status"]["sync"]["comparedTo"]["source"]["helm"]["values"] == LEFT_OUT
    assert recorded["status"]["history"][0]["source"]["helm"]["values"] == LEFT_OUT
    assert recorded["status"]["health"] == {"status": "Healthy"}


def test_the_trace_hook_masks_every_source_kind_in_a_multi_source_list() -> None:
    answer = {
        "items": [
            {
                "metadata": {"name": "multi"},
                "spec": {
                    "sources": [
                        {
                            "repoURL": "https://charts.example.test",
                            "helm": {"valuesObject": {"token": _MADE_UP_VALUES_OBJECT}},
                        },
                        {
                            "repoURL": "https://git.example.test/app.git",
                            "plugin": {
                                "name": "example-plugin",
                                "env": [{"name": "SECRET_ISH", "value": _MADE_UP_PLUGIN_ENV}],
                                "parameters": [
                                    {"name": "p1", "string": _MADE_UP_PLUGIN_PARAM},
                                    {"name": "p2", "array": [_MADE_UP_PLUGIN_PARAM]},
                                    {"name": "p3", "map": {"k": _MADE_UP_PLUGIN_PARAM}},
                                ],
                            },
                        },
                        {
                            "repoURL": "https://git.example.test/kust.git",
                            "kustomize": {
                                "namePrefix": "prod-",
                                "patches": [
                                    {"target": {"kind": "Secret"}, "patch": _MADE_UP_PATCH}
                                ],
                            },
                        },
                        {
                            "repoURL": "https://git.example.test/jsonnet.git",
                            "directory": {
                                "jsonnet": {
                                    "extVars": [{"name": "pw", "value": _MADE_UP_EXT_VAR}],
                                    "tlas": [{"name": "pw", "value": _MADE_UP_EXT_VAR}],
                                }
                            },
                        },
                    ]
                },
            }
        ]
    }

    recorded = _hook(answer)

    text = json.dumps(recorded)
    for made_up in _ALL_MADE_UP:
        assert made_up not in text
    sources = recorded["items"][0]["spec"]["sources"]
    assert sources[0]["helm"]["valuesObject"] == LEFT_OUT
    assert sources[1]["plugin"]["env"] == [{"name": "SECRET_ISH", "value": LEFT_OUT}]
    assert sources[1]["plugin"]["name"] == "example-plugin"
    assert [p["name"] for p in sources[1]["plugin"]["parameters"]] == ["p1", "p2", "p3"]
    assert sources[2]["kustomize"]["namePrefix"] == "prod-"
    assert sources[2]["kustomize"]["patches"][0]["target"] == {"kind": "Secret"}


def test_the_trace_hook_masks_an_application_inside_a_managed_resource_state() -> None:
    child = copy.deepcopy(_APPLICATION)
    answer = {
        "items": [
            {
                "kind": "Application",
                "name": "child",
                "targetState": json.dumps(child),
                "liveState": json.dumps(child),
            },
            {"kind": "Service", "name": "web", "targetState": '{"kind": "Service"}'},
        ]
    }

    recorded = _hook(answer)

    text = json.dumps(recorded)
    assert _MADE_UP_HELM_VALUE not in text
    assert _MADE_UP_PARAM_VALUE not in text
    target_state = json.loads(recorded["items"][0]["targetState"])
    assert target_state["spec"]["source"]["helm"]["values"] == LEFT_OUT
    assert target_state["spec"]["source"]["chart"] == "guestbook"
    # A state with nothing to mask is kept byte for byte.
    assert recorded["items"][1]["targetState"] == '{"kind": "Service"}'


def test_the_trace_hook_keeps_an_answer_without_source_values() -> None:
    answer = {"nodes": [{"kind": "Pod", "name": "web-1", "health": {"status": "Healthy"}}]}

    assert _hook(copy.deepcopy(answer)) == answer


def test_the_trace_hook_gives_nothing_for_an_empty_body_and_withholds_a_non_json_body() -> None:
    connector = ArgoCdConnector(credentials_loader=_stub_loader)

    assert connector.trace_response_body(httpx.Response(204)) is None
    withheld = connector.trace_response_body(httpx.Response(502, text="<html>gw</html>"))
    assert withheld == TRACE_BODY_WITHHELD


@pytest.mark.parametrize(
    "key", ["liveState", "targetState", "normalizedLiveState", "predictedLiveState"]
)
def test_the_trace_hook_leaves_out_resource_state_text_that_does_not_parse(key: str) -> None:
    open_brace_missing = json.dumps({"spec": {"source": _HELM_SOURCE}})[1:]
    answer = {
        "items": [
            {"kind": "ConfigMap", key: open_brace_missing},
            {"kind": "Service", key: "null"},
            {"kind": "Secret", key: ""},
        ]
    }

    recorded = _hook(answer)

    assert recorded["items"][0][key] == LEFT_OUT
    assert recorded["items"][1][key] == "null"
    assert recorded["items"][2][key] == ""


def test_the_trace_hook_withholds_a_body_the_mask_cannot_walk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import meho_backplane.connectors.argocd.trace_mask as trace_mask_mod

    def _boom(_value: Any) -> Any:
        raise RuntimeError("mask failed")

    monkeypatch.setattr(trace_mask_mod, "mask_answer", _boom)

    redaction = _filtered(httpx.Response(200, json=copy.deepcopy(_APPLICATION)))

    assert redaction.response_body == TRACE_BODY_WITHHELD
    assert redaction.uncertain is False
    assert _MADE_UP_HELM_VALUE not in json.dumps(redaction.response_body)


#: A made-up client private key, as base64 text the way Argo CD sends it: no
#: PEM header, and a field name the shared filter does not see as secret.
_MADE_UP_CLUSTER_KEY = base64.b64encode(b"zz-made-up-cluster-key-88").decode()
_MADE_UP_REPO_KEY = base64.b64encode(b"zz-made-up-repo-key-99").decode()
_MADE_UP_BEARER = "zz-made-up-cluster-bearer-10"

_CLUSTER_LIST: dict[str, Any] = {
    "metadata": {},
    "items": [
        {
            "server": "https://kubernetes.example.test:6443",
            "name": "prod",
            "config": {
                "bearerToken": _MADE_UP_BEARER,
                "tlsClientConfig": {
                    "insecure": False,
                    "certData": "Y2VydC1pcy1wdWJsaWM=",
                    "keyData": _MADE_UP_CLUSTER_KEY,
                },
            },
            "connectionState": {"status": "Successful"},
        }
    ],
}

_REPO_LIST: dict[str, Any] = {
    "metadata": {},
    "items": [
        {
            "repo": "https://git.example.test/team/apps.git",
            "type": "git",
            "tlsClientCertData": "Y2VydC1pcy1wdWJsaWM=",
            "tlsClientCertKey": _MADE_UP_REPO_KEY,
        }
    ],
}


def test_the_trace_hook_masks_a_cluster_client_key_and_keeps_the_rest() -> None:
    recorded = _hook(copy.deepcopy(_CLUSTER_LIST))

    assert _MADE_UP_CLUSTER_KEY not in json.dumps(recorded)
    tls = recorded["items"][0]["config"]["tlsClientConfig"]
    assert tls == {"insecure": False, "certData": "Y2VydC1pcy1wdWJsaWM=", "keyData": LEFT_OUT}
    assert recorded["items"][0]["name"] == "prod"
    assert recorded["items"][0]["connectionState"] == {"status": "Successful"}


def test_the_trace_hook_masks_a_repository_client_key() -> None:
    recorded = _hook(copy.deepcopy(_REPO_LIST))

    assert _MADE_UP_REPO_KEY not in json.dumps(recorded)
    assert recorded["items"][0]["tlsClientCertKey"] == LEFT_OUT
    assert recorded["items"][0]["tlsClientCertData"] == "Y2VydC1pcy1wdWJsaWM="
    assert recorded["items"][0]["repo"] == "https://git.example.test/team/apps.git"


@pytest.mark.parametrize(
    "tls_client_config",
    [
        None,
        "not-an-object",
        [],
        {},
        {"keyData": None},
        {"keyData": {"nested": _MADE_UP_CLUSTER_KEY}},
        [{"keyData": _MADE_UP_CLUSTER_KEY}],
        json.dumps({"keyData": _MADE_UP_CLUSTER_KEY}),
        0,
    ],
    ids=[
        "null",
        "text",
        "list",
        "empty",
        "null-key",
        "object-key",
        "list-with-key",
        "json-text-with-key",
        "number",
    ],
)
def test_the_trace_hook_handles_an_odd_tls_client_config(tls_client_config: Any) -> None:
    answer = {"items": [{"name": "prod", "config": {"tlsClientConfig": tls_client_config}}]}

    recorded = _hook(answer)

    assert _MADE_UP_CLUSTER_KEY not in json.dumps(recorded)
    tls = recorded["items"][0]["config"]["tlsClientConfig"]
    if isinstance(tls_client_config, dict):
        if "keyData" in tls_client_config:
            assert tls["keyData"] == LEFT_OUT
    elif tls_client_config is not None:
        assert tls == LEFT_OUT


@pytest.mark.parametrize(
    "tls_client_config",
    [[{"keyData": _MADE_UP_CLUSTER_KEY}], json.dumps({"keyData": _MADE_UP_CLUSTER_KEY})],
    ids=["list-with-key", "json-text-with-key"],
)
def test_the_filtered_trace_holds_no_key_in_a_tls_client_config_that_is_not_an_object(
    tls_client_config: Any,
) -> None:
    answer = {"items": [{"name": "prod", "config": {"tlsClientConfig": tls_client_config}}]}

    redaction = _filtered(httpx.Response(200, json=answer))

    assert _MADE_UP_CLUSTER_KEY not in json.dumps(redaction.response_body)


def test_the_trace_hook_leaves_key_data_outside_a_tls_client_config() -> None:
    answer = {"kind": "ConfigMap", "data": {"keyData": "plain-setting"}}

    assert _hook(copy.deepcopy(answer)) == answer


def test_the_filtered_trace_holds_no_cluster_key_or_bearer() -> None:
    redaction = _filtered(httpx.Response(200, json=_CLUSTER_LIST))

    text = json.dumps(redaction.response_body)
    assert _MADE_UP_CLUSTER_KEY not in text
    assert _MADE_UP_BEARER not in text
    assert redaction.uncertain is False


def test_the_trace_keeps_a_json_string_answer_after_the_filter() -> None:
    redaction = _filtered(httpx.Response(200, json="hello"))

    assert redaction.response_body == "hello"
    assert redaction.uncertain is False


def test_the_trace_keeps_non_ascii_text_under_the_size_limit() -> None:
    text = "\u00e4" * 12_000
    response = httpx.Response(
        200,
        content=json.dumps(text, ensure_ascii=False).encode(),
        headers={"content-type": "application/json"},
    )
    assert len(response.content) < MAX_SPAN_BODY_BYTES

    redaction = _filtered(response)

    assert redaction.response_body == text
    assert redaction.uncertain is False


def test_the_trace_stays_operator_only_for_json_sent_as_plain_text() -> None:
    response = httpx.Response(
        200,
        content=json.dumps(_APPLICATION).encode(),
        headers={"content-type": "text/plain"},
    )

    redaction = _filtered(response)

    assert redaction.uncertain is True
    assert redaction.response_body == BODY_OMITTED_MARKER
    assert _MADE_UP_HELM_VALUE not in json.dumps(redaction.response_body)


def test_the_trace_stays_operator_only_for_an_answer_over_the_size_limit() -> None:
    big = copy.deepcopy(_APPLICATION)
    big["spec"]["source"] = copy.deepcopy(_HELM_SOURCE)
    big["spec"]["source"]["helm"]["values"] = "x" * MAX_SPAN_BODY_BYTES + _MADE_UP_HELM_VALUE

    redaction = _filtered(httpx.Response(200, json=big))

    assert redaction.uncertain is True
    assert redaction.response_body == BODY_OMITTED_MARKER
    assert _MADE_UP_HELM_VALUE not in json.dumps(redaction.response_body)


def test_the_trace_holds_no_body_of_an_answer_one_byte_over_the_size_limit() -> None:
    # An Application of exactly the size limit, then a newline: a cut at the
    # limit takes only the newline and leaves JSON that parses.
    app = copy.deepcopy(_APPLICATION)
    app["metadata"]["annotations"] = {"note": ""}
    size = len(json.dumps(app).encode())
    app["metadata"]["annotations"]["note"] = "x" * (MAX_SPAN_BODY_BYTES - size)
    body = json.dumps(app).encode()
    assert len(body) == MAX_SPAN_BODY_BYTES
    response = httpx.Response(
        200, content=body + b"\n", headers={"content-type": "application/json"}
    )

    redaction = _filtered(response)

    assert redaction.uncertain is True
    assert redaction.response_body == BODY_OMITTED_MARKER
    for made_up in (_MADE_UP_HELM_VALUE, _MADE_UP_PARAM_VALUE):
        assert made_up not in json.dumps(redaction.response_body)


# ---------------------------------------------------------------------------
# Recorded dispatches
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_flight_recorder_config_cache_for_testing()
    yield
    get_settings.cache_clear()
    reset_flight_recorder_config_cache_for_testing()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


class _FakeRedis:
    """In-memory async Valkey stand-in for the result handle store."""

    def __init__(self) -> None:
        self.store: dict[str, bytes] = {}

    async def set(self, name: str, value: Any, ex: int | None = None) -> None:
        self.store[name] = value if isinstance(value, bytes) else str(value).encode()

    async def get(self, name: str) -> bytes | None:
        return self.store.get(name)


@pytest.fixture
def shared_store(monkeypatch: pytest.MonkeyPatch) -> ResultHandleStore:
    """One store wired into both the agent copy mint and the result_query read."""
    store = ResultHandleStore(_FakeRedis())  # type: ignore[arg-type]
    monkeypatch.setattr(agent_read_mod, "get_result_handle_store", lambda: store)
    monkeypatch.setattr(result_query_core, "get_result_handle_store", lambda: store)
    return store


async def _seed_tenant_and_target() -> UUID:
    tenant_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            Tenant(
                id=tenant_id,
                slug=f"argocd-trace-{tenant_id.hex[:8]}",
                name="Argo CD trace mask",
                flight_recorder_enabled=True,
            )
        )
        await session.commit()
    async with get_sessionmaker()() as session:
        session.add(
            TargetORM(
                tenant_id=tenant_id,
                name=_TARGET_NAME,
                aliases=[],
                product="argocd",
                host=_ARGOCD_HOST,
                port=443,
                fqdn=None,
                secret_ref="example/argocd/api-token",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                fingerprint={"version": "3.x"},
                preferred_impl_id="argocd-api",
                notes="seeded by test_connectors_argocd_trace_mask",
            )
        )
        await session.commit()
    return tenant_id


@pytest.fixture
async def recorded_argocd() -> AsyncIterator[Operator]:
    """Register the ops, seed a tenant with the recorder on, and a target in it."""
    set_default_reducer(PassThroughReducer())
    await ArgoCdConnector.register_operations()
    tenant_id = await _seed_tenant_and_target()
    connector = ArgoCdConnector(credentials_loader=_stub_loader)
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    _CONNECTOR_INSTANCE_CACHE[ArgoCdConnector] = connector  # type: ignore[assignment]
    yield Operator(
        sub="argocd-trace-mask-operator",
        name="Argo CD trace mask operator",
        email=None,
        raw_jwt="<argocd-trace-mask-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )
    await connector.aclose()


async def _stored_spans(tenant_id: UUID) -> tuple[DispatchTrace, list[DispatchTraceSpan]]:
    async with get_sessionmaker()() as session:
        header = (
            await session.execute(select(DispatchTrace).where(DispatchTrace.tenant_id == tenant_id))
        ).scalar_one()
        spans = list(
            (
                await session.execute(
                    select(DispatchTraceSpan)
                    .where(DispatchTraceSpan.trace_id == header.id)
                    .order_by(DispatchTraceSpan.seq.asc())
                )
            )
            .scalars()
            .all()
        )
        return header, spans


_MANAGED_RESOURCES: dict[str, Any] = {
    "items": [
        {
            "kind": "Application",
            "name": "child",
            "targetState": json.dumps(_APPLICATION),
            "liveState": json.dumps(_APPLICATION),
        }
    ]
}

_READS: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = [
    ("argocd.app.get", f"/api/v1/applications/{_APP_NAME}", {"name": _APP_NAME}, _APPLICATION),
    ("argocd.app.list", "/api/v1/applications", {}, {"items": [_APPLICATION], "metadata": {}}),
    (
        "argocd.app.diff",
        f"/api/v1/applications/{_APP_NAME}/managed-resources",
        {"name": _APP_NAME},
        _MANAGED_RESOURCES,
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "path", "params", "answer"), _READS, ids=[row[0] for row in _READS]
)
async def test_application_read_trace_and_agent_copy_hold_no_helm_value(
    recorded_argocd: Operator,
    shared_store: ResultHandleStore,
    op_id: str,
    path: str,
    params: dict[str, Any],
    answer: dict[str, Any],
) -> None:
    operator = recorded_argocd
    with respx.mock(base_url=_ARGOCD_BASE_URL, assert_all_called=False) as mock:
        mock.get(path).respond(200, json=answer)
        result = await call_operation(
            operator,
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": op_id,
                "target": {"name": _TARGET_NAME},
                "params": params,
            },
        )
    assert result["status"] == "ok", f"{op_id} failed: {result.get('error')}"
    # The caller's answer stays as Argo CD sent it.
    assert _MADE_UP_PARAM_VALUE in json.dumps(result)

    # The stored trace: the vendor answer is recorded, with the values masked.
    header, spans = await _stored_spans(operator.tenant_id)
    assert header.redaction_uncertain is False
    vendor_calls = [span for span in spans if span.span_kind == "vendor_call"]
    assert len(vendor_calls) == 1
    assert vendor_calls[0].attributes["body_recorded"] is True
    stored = json.dumps([span.attributes for span in spans])
    assert LEFT_OUT in stored
    assert "guestbook" in stored
    for made_up in (_MADE_UP_HELM_VALUE, _MADE_UP_PARAM_VALUE):
        assert made_up not in stored

    # The agent copy: the handle pages the same spans back, still masked.
    handle_json = result["extras"][AGENT_TRACE_HANDLE_EXTRA_KEY]
    window = await read_result_window(operator, UUID(handle_json["handle_id"]), offset=0, limit=50)
    assert window["total_rows"] >= 1
    for made_up in (_MADE_UP_HELM_VALUE, _MADE_UP_PARAM_VALUE):
        assert made_up not in json.dumps(window)
        assert made_up not in json.dumps(handle_json)


_STATE_TEXT = json.dumps({"spec": {"source": _HELM_SOURCE}})

#: Resource states that do not parse: the last closing brace, or the opening
#: brace, is missing.
_BROKEN_STATES = {
    "closing-brace-missing": _STATE_TEXT[:-1],
    "opening-brace-missing": _STATE_TEXT[1:],
}


@pytest.mark.asyncio
@pytest.mark.parametrize("broken_state", list(_BROKEN_STATES.values()), ids=list(_BROKEN_STATES))
async def test_diff_trace_and_agent_copy_hold_no_resource_text_that_does_not_parse(
    recorded_argocd: Operator,
    shared_store: ResultHandleStore,
    broken_state: str,
) -> None:
    operator = recorded_argocd
    answer = {"items": [{"kind": "ConfigMap", "liveState": broken_state, "targetState": "null"}]}
    with respx.mock(base_url=_ARGOCD_BASE_URL, assert_all_called=False) as mock:
        mock.get(f"/api/v1/applications/{_APP_NAME}/managed-resources").respond(200, json=answer)
        result = await call_operation(
            operator,
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": "argocd.app.diff",
                "target": {"name": _TARGET_NAME},
                "params": {"name": _APP_NAME},
            },
        )
    assert result["status"] == "ok", f"argocd.app.diff failed: {result.get('error')}"

    header, spans = await _stored_spans(operator.tenant_id)
    assert header.redaction_uncertain is False
    stored = json.dumps([span.attributes for span in spans])
    assert LEFT_OUT in stored
    assert "ConfigMap" in stored
    for made_up in (_MADE_UP_HELM_VALUE, _MADE_UP_PARAM_VALUE):
        assert made_up not in stored

    handle_json = result["extras"][AGENT_TRACE_HANDLE_EXTRA_KEY]
    window = await read_result_window(operator, UUID(handle_json["handle_id"]), offset=0, limit=50)
    assert window["total_rows"] >= 1
    for made_up in (_MADE_UP_HELM_VALUE, _MADE_UP_PARAM_VALUE):
        assert made_up not in json.dumps(window)


_KEY_READS: list[tuple[str, str, dict[str, Any], tuple[str, ...]]] = [
    (
        "argocd.cluster.list",
        "/api/v1/clusters",
        _CLUSTER_LIST,
        (_MADE_UP_CLUSTER_KEY, _MADE_UP_BEARER),
    ),
    ("argocd.repo.list", "/api/v1/repositories", _REPO_LIST, (_MADE_UP_REPO_KEY,)),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "path", "answer", "secrets"), _KEY_READS, ids=[row[0] for row in _KEY_READS]
)
async def test_cluster_and_repo_trace_hold_no_client_key_for_either_tenant(
    recorded_argocd: Operator,
    shared_store: ResultHandleStore,
    op_id: str,
    path: str,
    answer: dict[str, Any],
    secrets: tuple[str, ...],
) -> None:
    """Two tenants, each with a target of the same name: each trace is its own and holds no key."""
    first = recorded_argocd
    second_tenant = await _seed_tenant_and_target()
    second = first.model_copy(update={"tenant_id": second_tenant, "sub": "argocd-trace-mask-other"})

    for operator in (first, second):
        with respx.mock(base_url=_ARGOCD_BASE_URL, assert_all_called=False) as mock:
            mock.get(path).respond(200, json=answer)
            result = await call_operation(
                operator,
                {
                    "connector_id": _CONNECTOR_ID,
                    "op_id": op_id,
                    "target": {"name": _TARGET_NAME},
                    "params": {},
                },
            )
        assert result["status"] == "ok", f"{op_id} failed: {result.get('error')}"
        for secret in secrets:
            assert secret not in json.dumps(result)

        header, spans = await _stored_spans(operator.tenant_id)
        assert header.tenant_id == operator.tenant_id
        stored = json.dumps([span.attributes for span in spans])
        assert LEFT_OUT in stored
        for secret in secrets:
            assert secret not in stored

        handle_json = result["extras"][AGENT_TRACE_HANDLE_EXTRA_KEY]
        window = await read_result_window(
            operator, UUID(handle_json["handle_id"]), offset=0, limit=50
        )
        for secret in secrets:
            assert secret not in json.dumps(window)
