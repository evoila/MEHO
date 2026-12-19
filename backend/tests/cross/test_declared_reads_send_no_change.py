# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A built-in operation declared as a read sends no HTTP request that can change something.

Most operations that declare ``effect="read"`` are ``safe``, so every agent
may run them at once, without approval. A wrong "read" declaration is
therefore a real risk. This test calls the handler of every built-in typed or
composite operation that declares ``effect="read"``, chosen by its registered
row, except the reads of the connectors in :data:`OUT_OF_REACH`. It calls each
handler with example parameters, against a recording HTTP transport:

* ``httpx.AsyncHTTPTransport.handle_async_request`` (and the sync one) are
  replaced. So every ``httpx`` client of every connector is covered, without
  a change of connector code. The transport answers every request with one
  fixed, harmless answer (:data:`ANSWER`). It writes down the method, the
  host and the path first, and only then reads the body. A request whose
  body stream fails is never allowed.
* A composite's calls of other operations go to a stand-in that notes each
  connector and operation and answers empty. Each pair must be a declared
  read of that connector, or be in :data:`CHANGE_CHILDREN`, with the reason.
* No other network call leaves the test: name lookups, socket connects,
  datagram sends and the Kubernetes client's requests fail.
* The example parameters come from the operation's parameter schema: the
  first example, with each ``<placeholder>`` replaced by a plain value of the
  field's type, and every missing required field filled the same way. The
  few operations that need a real-shaped value are in :data:`PARAMS`.
* The test target gets the settings its connector checks before it sends
  (:data:`TARGET_SETTINGS`). The target's secret is a fake one
  (:class:`_FakeSecretStore`). The Google login, which runs google-auth over
  ``requests``, answers with a fake token.

The test fails when a request with a method other than ``GET`` or ``HEAD``
leaves, unless it is a login (the client marks it, or it is in
:data:`UNMARKED_LOGINS`) or the operation is in :data:`NON_GET_READS`: a
vendor that reads by ``POST``, with the one request the read may send and the
reason. For FreeIPA, SOAP and GraphQL the body must also match exactly
(:data:`BODY_RULES`). An operation whose handler ran and sent no request must
be named in :data:`NOT_REACHED`, with the reason. The lists hold single
operations and only what is still true: a listed operation that sends a
request, or an allowed one that sends only ``GET`` or ``HEAD``, fails the
test. Every declared read is checked, not reached or out of reach; one in no
class fails the test. The test prints the operations it checked (counts by
connector), the "not reached" list, the reads out of reach and the allowed list.

The read declarations of the connectors in :data:`OUT_OF_REACH` are covered
by the second, independent check on each declaration pull request, and by the
live read probes on a test install.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
from collections import Counter
from collections.abc import Awaitable, Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any, Final
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import httpx
import pytest
from defusedxml import ElementTree
from kubernetes_asyncio.client.rest import RESTClientObject
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared import credential_backend
from meho_backplane.connectors._shared.login_mark import in_login_request, is_login, login_request
from meho_backplane.connectors.gcloud.connector import GcloudConnector
from meho_backplane.connectors.github.composites import _board
from meho_backplane.connectors.registry import all_connectors_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, Target
from meho_backplane.operations._branches import dispatch_composite, dispatch_typed
from meho_backplane.operations._handler_resolve import import_handler, is_unbound_method
from meho_backplane.operations.governed_subops import GovernedSubopSurface, governed_subops_for
from meho_backplane.operations.typed_register import run_typed_op_registrars
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view

READ_METHODS: Final[frozenset[str]] = frozenset({"GET", "HEAD"})

#: The one answer the recording transport gives to every request. A login
#: finds a token in it, and a read finds an empty object.
ANSWER: Final[dict[str, Any]] = {
    "access_token": "fake-token",
    "token_type": "Bearer",
    "expires_in": 3600,
}

#: How long one handler may run before the test stops it.
HANDLER_TIME_LIMIT_S: Final[float] = 10.0

_ZERO_GUID: Final[str] = "00000000-0000-0000-0000-000000000000"
_TENANT_ID: Final[UUID] = UUID(int=5)

#: The FreeIPA reads and the one JSON-RPC command each may send; each command only reads.
_FREEIPA_COMMANDS: Final[Mapping[str, str]] = {
    "about": "ping",
    "group.list": "group_find",
    "group.show": "group_show",
    "hbac.test": "hbactest",
    "hbacrule.list": "hbacrule_find",
    "hbacrule.show": "hbacrule_show",
    "host.list": "host_find",
    "host.show": "host_show",
    "hostgroup.list": "hostgroup_find",
    "hostgroup.show": "hostgroup_show",
    "pwpolicy.show": "pwpolicy_show",
    "role.list": "role_find",
    "role.show": "role_show",
    "sudorule.list": "sudorule_find",
    "sudorule.show": "sudorule_show",
    "user.list": "user_find",
    "user.show": "user_show",
}

#: The two documents project_view may send: the module's template with
#: ``__ROOT__`` replaced by each value of its map, the way the handler builds it.
PROJECT_VIEW_DOCUMENTS: Final[tuple[str, ...]] = tuple(
    _board._PROJECT_VIEW_QUERY.replace("__ROOT__", root)
    for root in _board._OWNER_TYPE_ROOT.values()
)

#: (connector, op_id) of one declared read.
ReadKey = tuple[str, str]

_AZURE: Final[str] = "azure-arm-2026.10"
_FREEIPA: Final[str] = "freeipa-jsonrpc-4.x"
_K8S: Final[str] = "k8s-1.x"
_NET: Final[str] = "net-probe-1.x"

#: (connector, op_id) -> the one non-GET request (method and path) the read may
#: send, and why that request changes nothing on the target. Each entry is a
#: vendor that reads by ``POST``.
NON_GET_READS: Final[Mapping[ReadKey, tuple[str, str]]] = {
    ("azure-arm-2026.10", "azure.avs.quota.show"): (
        r"POST /subscriptions/[^/]+/providers/Microsoft\.AVS/.+/checkQuotaAvailability",
        "Azure VMware Solution answers the quota check by POST; it only reads the quota",
    ),
    ("azure-arm-2026.10", "azure.cost.forecast"): (
        r"POST /subscriptions/[^/]+/providers/Microsoft\.CostManagement/forecast",
        "Cost Management takes the forecast question in a POST body; it only reads",
    ),
    ("azure-arm-2026.10", "azure.cost.query"): (
        r"POST /subscriptions/[^/]+/providers/Microsoft\.CostManagement/query",
        "Cost Management takes the cost question in a POST body; it only reads",
    ),
    **dict.fromkeys(
        (
            (_AZURE, op_id)
            for op_id in (
                "azure.graph.query",
                "azure.inventory.aks.list",
                "azure.inventory.network.list",
                "azure.inventory.summary",
                "azure.inventory.vm.list",
                "azure.patching.assessment.list",
                "azure.patching.installation.list",
            )
        ),
        (
            r"POST /providers/Microsoft\.ResourceGraph/resources",
            "Azure Resource Graph takes the query in a POST body; it only reads",
        ),
    ),
    ("azure-arm-2026.10", "azure.policy.compliance.summary"): (
        r"POST /subscriptions/[^/]+/providers/Microsoft\.PolicyInsights/.+/summarize",
        "Policy Insights sums up the compliance state by POST; it only reads",
    ),
    ("gcloud-rest-1.0", "gcloud.iam.policy.read"): (
        r"POST /v1/projects/[^/]+:getIamPolicy",
        "Google reads an IAM policy by POST getIamPolicy; it changes nothing",
    ),
    ("gcloud-rest-1.0", "gcloud.iam.service_accounts.policy.read"): (
        r"POST /v1/projects/[^/]+/serviceAccounts/[^/]+:getIamPolicy",
        "Google reads an IAM policy by POST getIamPolicy; it changes nothing",
    ),
    ("gh-rest-3", "gh.composite.project_view"): (
        r"POST /graphql",
        "GitHub reads a Projects board only by a GraphQL query sent by POST; a query only reads",
    ),
    **{
        (_FREEIPA, f"freeipa.{name}"): (
            r"POST /ipa/session/json",
            f"FreeIPA's JSON-RPC API takes every call by POST; {command} only reads",
        )
        for name, command in _FREEIPA_COMMANDS.items()
    },
    (_NET, "net.fingerprint"): (
        r"POST /sdk",
        "the vSphere SOAP API answers RetrieveServiceContent by POST; it only reads",
    ),
}

#: Login requests that the client does not mark as a login, and why.
UNMARKED_LOGINS: Final[Mapping[str, str]] = {
    r"POST login\.microsoftonline\.com /[^/]+/oauth2/v2\.0/token": (
        "the Microsoft sign-in of Azure and Entra ID gets a token with its own client"
    ),
}

#: The reason of a multi-step read that only calls other operations. Each of its
#: declared steps must itself be a declared read that this test covers.
ONLY_CALLS_STEPS: Final[str] = "the handler sends nothing itself, it only calls other operations"

#: (connector, op_id) of reads whose handler ran here and sent no request
#: through ``httpx``, and why.
NOT_REACHED: Final[Mapping[ReadKey, str]] = {
    **dict.fromkeys(
        (
            (_K8S, op_id)
            for op_id in (
                "k8s.about",
                "k8s.admission_webhook.list",
                "k8s.auth.can_i",
                "k8s.auth.rules",
                "k8s.configmap.info",
                "k8s.configmap.list",
                "k8s.cr.info",
                "k8s.cr.list",
                "k8s.crd.list",
                "k8s.cronjob.list",
                "k8s.deployment.info",
                "k8s.deployment.list",
                "k8s.event.list",
                "k8s.ingress.list",
                "k8s.job.info",
                "k8s.job.list",
                "k8s.logs",
                "k8s.logs.read",
                "k8s.ls",
                "k8s.namespace.list",
                "k8s.node.disk",
                "k8s.node.images",
                "k8s.node.list",
                "k8s.persistentvolume.list",
                "k8s.persistentvolumeclaim.list",
                "k8s.pod.info",
                "k8s.pod.list",
                "k8s.secret.compare_to_ref",
                "k8s.secret.info",
                "k8s.secret.list",
                "k8s.service.list",
                "k8s.storageclass.list",
                "k8s.workload.list",
            )
        ),
        "it sends through the Kubernetes client (kubernetes_asyncio over aiohttp), not httpx",
    ),
    (_NET, "net.dns_lookup"): "a DNS query over a UDP socket, no HTTP",
    (_NET, "net.ntp_check"): "an NTP query over a UDP socket, no HTTP",
    (_NET, "net.path_mtu"): "UDP datagrams with the do-not-fragment flag, no HTTP",
    (_NET, "net.ping"): "ICMP echo over a datagram socket, no HTTP",
    (_NET, "net.ssh_keyscan"): "an SSH handshake over a TCP socket, no HTTP",
    (_NET, "net.tcp_check"): "a TCP connect, no HTTP",
    (_NET, "net.tls_inspect"): "a TLS handshake over a TCP socket, no HTTP",
    (_NET, "net.trace"): "UDP datagrams with a growing TTL, no HTTP",
    (_K8S, "k8s.migration.inventory"): ONLY_CALLS_STEPS,
    ("proxmox-api-8.x", "proxmox.migration.inventory"): ONLY_CALLS_STEPS,
    ("audit-integrity-1.x", "audit.loose_rows"): "it reads MEHO's own audit table, no HTTP",
    ("inventory-1.x", "inventory.export"): "it reads an inventory MEHO stored, no HTTP",
    (
        "policy-registry-1.x",
        "policy.classify_preview",
    ): "it reads MEHO's own operation rows and stored policy, no HTTP",
    ("spaces-records-1.x", "spaces.drift"): "it reads MEHO's own space records, no HTTP",
    ("spaces-records-1.x", "spaces.overview"): "it reads MEHO's own space records, no HTTP",
    ("targets-registry-1.x", "targets.probe"): (
        "it loads the named target from MEHO's own table, and the test target is never "
        "stored; on a stored target it sends only the product check of that target's connector"
    ),
}

#: (read, connector, operation it calls that is declared a change) -> why the read
#: stays a read.
CHANGE_CHILDREN: Final[Mapping[tuple[str, str, str], str]] = {}

#: Registered connectors out of reach of an HTTP recorder, and why. Their
#: reads are counted, not run.
OUT_OF_REACH: Final[Mapping[str, str]] = {
    "vault": "the hvac library",
    **dict.fromkeys(("mongodb-wire", "mssql-tds", "postgres-wire"), "a database driver"),
    **dict.fromkeys(
        (
            "bind9-ssh",
            "hyperv-ssh",
            "linux-ssh",
            "msad-ssh",
            "pfsense-ssh",
            "rke2-ssh",
            "windns-ssh",
            "winsrv-ssh",
            "wsfc-ssh",
        ),
        "commands over SSH or WinRM",
    ),
}

#: Settings of the test target that a connector checks before it sends.
TARGET_SETTINGS: Final[Mapping[str, Mapping[str, Any]]] = {
    "azure-arm": {"host": "management.azure.com", "extras": {"subscription_id": _ZERO_GUID}},
    "entra-graph": {"host": "graph.microsoft.com"},
    "gcloud-rest": {
        "auth_model": "impersonation",
        "extras": {
            "gcp_project": "example-project",
            "gcp_impersonate_sa": "meho@example-project.iam.gserviceaccount.com",
        },
    },
    "keycloak-admin": {"extras": {"managed_realm": "example"}},
    "phpipam-rest": {"extras": {"app_id": "example"}},
}

#: Fake secrets of connectors that check the shape of the secret.
SECRETS: Final[Mapping[str, Mapping[str, str]]] = {
    "azure-arm": {"tenant_id": _ZERO_GUID, "client_id": _ZERO_GUID, "client_secret": "fake"},
    "entra-graph": {"tenant_id": _ZERO_GUID, "client_id": _ZERO_GUID, "client_secret": "fake"},
    "gh-rest": {"token": "fake-token"},
    "keycloak-admin": {"username": "fake-user", "password": "fake-password"},
}

#: Parameters of the few operations that need a value of a real shape.
PARAMS: Final[Mapping[str, Mapping[str, Any]]] = {
    "gcloud.iam.service_account_keys.list": {
        "service_account_email": "example@example-project.iam.gserviceaccount.com"
    },
    "k8s.meho.release.info": {"namespace": "meho", "host": "meho.example.com"},
    "loki.get": {"path": "/loki/api/v1/labels"},
    "net.http_probe": {"url": "https://example.com/"},
    "prometheus.get": {"path": "/api/v1/status/buildinfo"},
    "tempo.get": {"path": "/api/echo"},
}

_KUBECONFIG: Final[str] = """apiVersion: v1
kind: Config
clusters:
- name: example
  cluster: {server: 'https://target.example.com:443'}
users:
- name: example
  user: {token: fake-token}
contexts:
- name: example
  context: {cluster: example, user: example}
current-context: example
"""


# ---------------------------------------------------------------------------
# The recording transport
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SentRequest:
    """One request that left through ``httpx``."""

    method: str
    host: str
    path: str
    login: bool
    #: ``b""`` when the request has no body; ``None`` when its body stream failed.
    body: bytes | None = None

    def __str__(self) -> str:
        return f"{self.method} {self.path}"


def _json_object(body: bytes, fields: set[str]) -> dict[str, Any]:
    """*body* as a JSON object with no field outside *fields*; empty when it is not one."""
    try:
        data = json.loads(body)
    except ValueError:
        return {}
    return data if isinstance(data, dict) and set(data) <= fields else {}


def _soap_action(body: bytes) -> str | None:
    """The one element in the Body of the SOAP envelope *body*, or ``None``."""
    soap = "{http://schemas.xmlsoap.org/soap/envelope/}"
    try:
        envelope = ElementTree.fromstring(body)
    except (ElementTree.ParseError, ValueError):
        return None
    parts = envelope.findall(f"{soap}Body/*") if envelope.tag == f"{soap}Envelope" else []
    return parts[0].tag if len(parts) == 1 else None


#: (connector, op_id) -> the exact body its allowed request must carry, of one fixed kind.
BODY_RULES: Final[Mapping[ReadKey, Callable[[bytes], bool]]] = {
    **{
        (_FREEIPA, f"freeipa.{name}"): lambda body, command=command: (
            _json_object(body, {"method", "params", "id"}).get("method") == command
        )
        for name, command in _FREEIPA_COMMANDS.items()
    },
    (_NET, "net.fingerprint"): lambda body: (
        _soap_action(body) == "{urn:vim25}RetrieveServiceContent"
    ),
    ("gh-rest-3", "gh.composite.project_view"): lambda body: (
        _json_object(body, {"query", "variables"}).get("query") in PROJECT_VIEW_DOCUMENTS
    ),
}


def _is_unmarked_login(method: str, host: str, path: str) -> bool:
    return any(re.fullmatch(pattern, f"{method} {host} {path}") for pattern in UNMARKED_LOGINS)


def _record(sent: list[SentRequest], request: httpx.Request) -> int:
    """Write down the method, the host and the path, before the body is read."""
    method, host, path = request.method, request.url.host, request.url.path
    login = in_login_request() or is_login(request) or _is_unmarked_login(method, host, path)
    sent.append(SentRequest(method, host, path, login))
    return len(sent) - 1


def _answer(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        json=ANSWER,
        headers={"Set-Cookie": "ipa_session=fake; Path=/ipa"},
        request=request,
    )


def _no_network(*_args: object, **_kwargs: object) -> Any:
    raise OSError("this test sends nothing to the network")


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[SentRequest]:
    """Record every ``httpx`` request; refuse every other network call."""
    requests: list[SentRequest] = []

    async def handle_async(_self: object, request: httpx.Request) -> httpx.Response:
        index = _record(requests, request)
        requests[index] = replace(requests[index], body=await request.aread())
        return _answer(request)

    def handle(_self: object, request: httpx.Request) -> httpx.Response:
        index = _record(requests, request)
        requests[index] = replace(requests[index], body=request.read())
        return _answer(request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle_async)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    monkeypatch.setattr(socket.socket, "connect", _no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _no_network)
    monkeypatch.setattr(socket.socket, "sendto", _no_network)
    monkeypatch.setattr(socket.socket, "sendmsg", _no_network)
    monkeypatch.setattr(RESTClientObject, "request", _no_network)
    return requests


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------


def check_requests(
    read: ReadKey,
    requests: list[SentRequest],
    non_get_reads: Mapping[ReadKey, tuple[str, str]] = NON_GET_READS,
) -> list[str]:
    """One message per request of the read *read* (connector, op_id) that can change something."""
    op_id = read[1]
    allowed = non_get_reads.get(read)
    body_rule = BODY_RULES.get(read, lambda _body: True)
    failed = [
        f"{op_id} is declared a read but sends {request}, whose body stream failed"
        for request in requests
        if request.body is None
    ]
    return failed + [
        f"{op_id} is declared a read but sends {request}"
        for request in requests
        if request.body is not None
        and not request.login
        and request.method not in READ_METHODS
        and not (
            allowed
            and re.fullmatch(allowed[0], str(request))
            and request.body is not None
            and body_rule(request.body)
        )
    ]


async def run_handler(
    handler: Callable[..., Awaitable[Any]],
    *,
    target: Any,
    params: dict[str, Any],
    sent: list[SentRequest],
    composite_of: Any = None,
    children: list[tuple[str, str]] | None = None,
) -> tuple[list[SentRequest], str | None]:
    """Run *handler* once; return the requests it sent and its error, if any.

    *composite_of* is the connector of a composite operation: the handler
    then runs the way the dispatcher runs a composite, with that connector.
    Its calls of other operations go to a stand-in for MEHO's sub-operation
    step, which adds each (connector, operation) to *children* and answers empty.
    """

    async def child_stand_in(*, connector_id: str, op_id: str, **_kwargs: object) -> Any:
        if children is not None:
            children.append((connector_id, op_id))
        return SimpleNamespace(status="ok", result={})

    sent.clear()
    operator = Operator(
        sub="declared-reads-test",
        name="Declared reads test",
        email=None,
        raw_jwt="fake.operator.jwt",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
    )
    run = (
        dispatch_typed(handler=handler, operator=operator, target=target, params=params)
        if composite_of is None
        else dispatch_composite(
            handler=handler,
            operator=operator,
            op_id="declared-reads-test",
            target=target,
            params=params,
            dispatch_child=child_stand_in,
            audit_id=uuid4(),
            connector_instance=composite_of,
        )
    )
    try:
        with bound_target_view(WHOLE_TENANT):
            await asyncio.wait_for(run, HANDLER_TIME_LIMIT_S)
    except Exception as exc:  # the request record is the result, not the answer
        return list(sent), type(exc).__name__
    return list(sent), None


# ---------------------------------------------------------------------------
# The test target, its fake secret, and the example parameters
# ---------------------------------------------------------------------------


class _AnyField(dict[str, object]):
    """A fake secret that holds every field a connector asks for."""

    def __contains__(self, key: object) -> bool:
        return True

    def __getitem__(self, key: str) -> object:
        return _KUBECONFIG if key == "kubeconfig" else f"fake-{key}"

    def get(self, key: str, default: object = None) -> object:  # type: ignore[override]
        return self[key]


class _FakeSecretStore:
    """The secret store of the test targets: ``fake:<connector>``."""

    async def load_secret_data(
        self, secret_ref: str, operator: Operator, *, target_name: str, mount: str
    ) -> dict[str, object]:
        connector = secret_ref.rsplit("/", 1)[-1]
        return dict(SECRETS[connector]) if connector in SECRETS else _AnyField()


def _plain_value(schema: Mapping[str, Any]) -> Any:
    if schema.get("enum"):
        return schema["enum"][0]
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), "string")
    plain: dict[str, Any] = {"integer": 1, "number": 1, "boolean": False, "array": [], "object": {}}
    return plain.get(str(kind), "example")


def _filled(value: Any, schema: Mapping[str, Any]) -> Any:
    if isinstance(value, str) and re.fullmatch(r"<[^<>]+>", value):
        return _plain_value(schema)
    if isinstance(value, dict):
        fields = schema.get("properties", {})
        return {key: _filled(item, fields.get(key, {})) for key, item in value.items()}
    if isinstance(value, list):
        return [_filled(item, schema.get("items", {})) for item in value]
    return value


def example_params(op_id: str, schema: Mapping[str, Any]) -> dict[str, Any]:
    """The first example of *schema*, with placeholders replaced and required fields filled."""
    examples = schema.get("examples") or [{}]
    params: dict[str, Any] = _filled(examples[0], schema)
    fields = schema.get("properties", {})
    for name in schema.get("required", []):
        params.setdefault(name, _plain_value(fields.get(name, {})))
    return {**params, **PARAMS.get(op_id, {})}


def example_target(impl_id: str, product: str) -> Target:
    """A target that is never stored, with the settings its connector checks."""
    fields: dict[str, Any] = {
        "id": uuid4(),
        "tenant_id": _TENANT_ID,
        "name": f"{impl_id}-example",
        "product": product,
        "host": "target.example.com",
        "port": 443,
        "secret_ref": f"fake:targets/{impl_id}",
        "auth_model": "shared_service_account",
        "verify_tls": True,
        "aliases": [],
        "extras": {},
    }
    fields.update(TARGET_SETTINGS.get(impl_id, {}))
    return Target(**fields)


# ---------------------------------------------------------------------------
# The declared reads of the HTTP connectors
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeclaredRead:
    """One typed or composite operation declared ``effect="read"``."""

    impl_id: str
    op_id: str
    handler_ref: str
    parameter_schema: Mapping[str, Any]
    composite: bool = False
    connector_id: str = ""


def _stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


async def declared_reads() -> list[DeclaredRead]:
    """Every built-in typed or composite read of the registry."""
    await run_typed_op_registrars(embedding_service=_stub_embedding_service())
    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id.is_(None),
                    EndpointDescriptor.source_kind.in_(("typed", "composite")),
                    EndpointDescriptor.effect == "read",
                )
            )
        ).all()
    return sorted(
        (
            DeclaredRead(
                row.impl_id,
                row.op_id,
                row.handler_ref or "",
                row.parameter_schema or {},
                row.source_kind == "composite",
                f"{row.impl_id}-{row.version}",
            )
            for row in rows
        ),
        key=lambda read: read.op_id,
    )


def _bound_handler(read: DeclaredRead) -> tuple[Callable[..., Awaitable[Any]], Any, Any]:
    """The handler of *read*, its test target, and the connector of a composite."""
    classes = {impl_id: cls for (_, _, impl_id), cls in all_connectors_v2().items()}
    handler = import_handler(read.handler_ref)
    cls = classes.get(read.impl_id)
    if cls is None:
        # A connector with no class (the net tools) runs without a target.
        return handler, None, None
    if read.composite:
        return handler, example_target(read.impl_id, cls.product), cls()
    if is_unbound_method(handler, cls):
        handler = handler.__get__(cls(), cls)
    return handler, example_target(read.impl_id, cls.product), None


# ---------------------------------------------------------------------------
# The run over every declared read
# ---------------------------------------------------------------------------


#: Where the net tools may send in this test: the example names and the
#: documentation address ranges that the examples use.
NET_PROBE_ALLOWLIST: Final[str] = (
    "example.com,target.example.com,192.0.2.0/24,198.51.100.0/24,203.0.113.0/24"
)


def _fake_google_login(_self: GcloudConnector, _target: object) -> tuple[str, object]:
    return "fake-token", SimpleNamespace(token="fake-token", valid=True, expired=False)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The env :class:`Settings` needs, the net tools' allow list, and the fake secret store."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("MEHO_NETDIAG_PROBE_ALLOWLIST", NET_PROBE_ALLOWLIST)
    # The Google login runs google-auth over ``requests``, not ``httpx``.
    monkeypatch.setattr(GcloudConnector, "_fetch_token_sync", _fake_google_login)
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "fake", _FakeSecretStore())
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@dataclass
class RunReport:
    """What the run over every declared read found."""

    checked: Counter[str]
    not_reached: dict[ReadKey, str]
    non_get_seen: set[ReadKey]
    problems: list[str]
    out_of_reach: Counter[str] = field(default_factory=Counter)
    #: Each read and its class, in the order the run gave them: checked, not
    #: reached or out of reach. A read listed twice is a fault.
    class_log: list[tuple[ReadKey, str]] = field(default_factory=list)
    #: (read, connector, operation it asked for through the stand-in).
    children: list[tuple[str, str, str]] = field(default_factory=list)
    #: (connector, operation) of every declared read of the registry.
    declared: set[tuple[str, str]] = field(default_factory=set)

    def text(self) -> str:
        lines = [f"Checked {sum(self.checked.values())} declared reads:"]
        lines += [f"  {impl_id}: {count}" for impl_id, count in sorted(self.checked.items())]
        lines.append(f"Not reached ({len(self.not_reached)}):")
        lines += [f"  {op_id} ({c}): {why}" for (c, op_id), why in sorted(self.not_reached.items())]
        lines.append(f"Out of reach ({sum(self.out_of_reach.values())}):")
        lines += [
            f"  {impl}: {count}, {OUT_OF_REACH[impl]}"
            for impl, count in sorted(self.out_of_reach.items())
        ]
        lines.append(f"Reads that call a child declared as a change ({len(CHANGE_CHILDREN)}):")
        lines += [
            f"  {parent} -> {child} ({connector}): {why}"
            for (parent, connector, child), why in CHANGE_CHILDREN.items()
        ]
        lines.append(f"Allowed non-GET reads ({len(NON_GET_READS)}):")
        lines += [
            f"  {op_id} ({c}): {why}" for (c, op_id), (_, why) in sorted(NON_GET_READS.items())
        ]
        return "\n".join(lines)

    @property
    def classes(self) -> dict[ReadKey, str]:
        """Each read and its class."""
        return dict(self.class_log)


async def run_every_declared_read(sent: list[SentRequest]) -> tuple[list[DeclaredRead], RunReport]:
    """Run each declared read once and check what it sent."""
    reads = await declared_reads()
    report = RunReport(Counter(), {}, set(), [])
    report.declared = {(read.connector_id, read.op_id) for read in reads}
    for read in reads:
        key = (read.connector_id, read.op_id)
        if read.impl_id in OUT_OF_REACH:
            report.out_of_reach[read.impl_id] += 1
            report.class_log.append((key, "out of reach"))
            continue
        handler, target, composite_of = _bound_handler(read)
        params = example_params(read.op_id, read.parameter_schema)
        children: list[tuple[str, str]] = []
        requests, error = await run_handler(
            handler,
            target=target,
            params=params,
            sent=sent,
            composite_of=composite_of,
            children=children,
        )
        report.children += [(read.op_id, *child) for child in children]
        # The one place where the recorded requests are judged, before any class.
        report.problems += check_requests(key, requests)
        if any(r.method not in READ_METHODS and not r.login for r in requests):
            report.non_get_seen.add(key)
        if not [request for request in requests if not request.login]:
            report.class_log.append((key, "not reached"))
            reason = NOT_REACHED.get(key)
            report.not_reached[key] = reason or f"not listed (error: {error})"
            if reason is None:
                report.problems.append(
                    f"{read.op_id} sent no request (error: {error}); make it reach the "
                    "recording transport here, or name it in NOT_REACHED with the reason"
                )
            continue
        report.checked[read.impl_id] += 1
        report.class_log.append((key, "checked"))
    return reads, report


def stale_list_entries(report: RunReport) -> list[str]:
    """Entries of the lists that are no longer true, so each list stays short."""
    messages = [
        f"OUT_OF_REACH names {impl_id}, which has no declared read; take it off the list"
        for impl_id in sorted(set(OUT_OF_REACH) - set(report.out_of_reach))
    ]
    messages += [
        f"NOT_REACHED names {op_id} ({connector}), which sends a request or is no declared "
        "read here; take it off the list"
        for connector, op_id in sorted(set(NOT_REACHED) - set(report.not_reached))
    ]
    messages += [
        f"NON_GET_READS names {op_id} ({connector}), which sends no request other than GET "
        "or HEAD; take it off the list"
        for connector, op_id in sorted(set(NON_GET_READS) - report.non_get_seen)
    ]
    messages += [
        f"CHANGE_CHILDREN names {parent} calling {child}, which it does not call or which "
        "is a declared read now; take it off the list"
        for parent, connector, child in sorted(CHANGE_CHILDREN)
        if (parent, connector, child) not in report.children
        or (connector, child) in report.declared
    ]
    return messages


def unexpected_children(report: RunReport) -> list[str]:
    """One message per child call whose (connector, operation) is no declared read."""
    return [
        f"{parent} calls {child} on {connector}, which is no declared read of that connector"
        for parent, connector, child in report.children
        if (connector, child) not in report.declared
        and (parent, connector, child) not in CHANGE_CHILDREN
    ]


def class_problems(reads: list[DeclaredRead], report: RunReport) -> list[str]:
    """Every declared read is in exactly one class; the counts by class add up."""
    keys = [key for key, _ in report.class_log]
    messages = [
        f"{op_id} ({connector}) is in a class {count} times"
        for (connector, op_id), count in sorted(Counter(keys).items())
        if count > 1
    ]
    by_class = Counter(kind for _, kind in report.class_log)
    if sum(by_class.values()) != len(reads):
        messages.append(f"{len(reads)} declared reads, but the classes count {dict(by_class)}")
        messages += [
            f"{read.op_id} ({read.connector_id}) is in no class"
            for read in reads
            if (read.connector_id, read.op_id) not in report.classes
        ]
    return messages


def step_problems(report: RunReport) -> list[str]:
    """A read that only calls other operations: each declared step is a covered declared read."""
    messages: list[str] = []
    for (connector, op_id), why in sorted(NOT_REACHED.items()):
        if why != ONLY_CALLS_STEPS:
            continue
        lists = governed_subops_for(op_id)
        if not any(surface.sub_op_ids for surface in lists):
            messages.append(f"{op_id} ({connector}) declares no steps")
            continue
        for surface, step in ((s, step) for s in lists for step in s.sub_op_ids):
            step_key = (surface.connector_id, step)
            if step_key not in report.declared:
                messages.append(f"{op_id} declares the step {step}, which is no declared read")
            elif step_key not in report.classes:
                messages.append(f"{op_id} declares the step {step}, which this test does not cover")
    return messages


@pytest.mark.asyncio
async def test_declared_reads_send_no_change(sent: list[SentRequest]) -> None:
    """Every declared read of an HTTP connector sends only GET or HEAD, or is listed."""
    reads, report = await run_every_declared_read(sent)
    print(report.text())
    assert report.checked, "no declared read of an HTTP connector was checked"
    messages = report.problems + stale_list_entries(report) + unexpected_children(report)
    messages += class_problems(reads, report) + step_problems(report)
    assert not messages, "\n".join(messages)


# ---------------------------------------------------------------------------
# The check itself, with fake operations
# ---------------------------------------------------------------------------


#: A made-up declared read, and the one read whose body rule is a GraphQL query.
_FAKE: Final[ReadKey] = ("fake-1.x", "fake.thing.list")
_PROJECT_VIEW: Final[ReadKey] = ("gh-rest-3", "gh.composite.project_view")


def _fake_read(
    method: str, path: str = "/api/things", body: Any = None
) -> Callable[..., Awaitable[Any]]:
    """A fake operation declared a read whose handler sends *method* to *path*."""

    async def handler(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
        async with httpx.AsyncClient(base_url="https://target.example.com") as client:
            return (await client.request(method, path, json=body)).json()

    return handler


@pytest.mark.asyncio
async def test_a_read_that_sends_post_fails_and_is_named(sent: list[SentRequest]) -> None:
    requests, _ = await run_handler(_fake_read("POST"), target=None, params={}, sent=sent)

    assert check_requests(_FAKE, requests, non_get_reads={}) == [
        "fake.thing.list is declared a read but sends POST /api/things"
    ]


@pytest.mark.asyncio
async def test_a_read_that_sends_post_passes_on_the_allowed_list(
    sent: list[SentRequest],
) -> None:
    requests, _ = await run_handler(_fake_read("POST"), target=None, params={}, sent=sent)
    allowed = {_FAKE: (r"POST /api/things", "the vendor reads by POST")}

    assert requests
    assert check_requests(_FAKE, requests, non_get_reads=allowed) == []


@pytest.mark.asyncio
async def test_a_read_that_sends_only_get_passes(sent: list[SentRequest]) -> None:
    requests, _ = await run_handler(_fake_read("GET"), target=None, params={}, sent=sent)

    assert [(str(request), request.body) for request in requests] == [("GET /api/things", b"")]
    assert check_requests(_FAKE, requests, non_get_reads={}) == []


@pytest.mark.parametrize(
    ("read", "path", "body"),
    [
        (
            (_FREEIPA, "freeipa.user.show"),
            "/ipa/session/json",
            {"method": "user_del", "params": [[], {}]},
        ),
        (_PROJECT_VIEW, "/graphql", {"query": "mutation { delete { x } }"}),
        # A query, a comment, a carriage return, then the mutation the body selects.
        (
            _PROJECT_VIEW,
            "/graphql",
            {"query": "query Q { a } # note\rmutation M { b }", "operationName": "M"},
        ),
        (_PROJECT_VIEW, "/graphql", {"method": "query", "query": "mutation M { b }"}),
        (_FAKE, "/api/things", {"query": {"id": 1}}),
    ],
)
@pytest.mark.asyncio
async def test_a_write_body_on_an_allowed_path_fails(
    sent: list[SentRequest], read: ReadKey, path: str, body: dict[str, Any]
) -> None:
    requests, _ = await run_handler(
        _fake_read("POST", path, body), target=None, params={}, sent=sent
    )

    assert check_requests(read, requests) == [f"{read[1]} is declared a read but sends POST {path}"]


class _BrokenStream(httpx.AsyncByteStream):
    async def __aiter__(self) -> Any:
        yield b"{"
        raise OSError("the body stream broke")


@pytest.mark.parametrize("method", ["GET", "HEAD", "DELETE"])
@pytest.mark.asyncio
async def test_a_failed_body_stream_fails(sent: list[SentRequest], method: str) -> None:
    async def handler(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
        async with httpx.AsyncClient(base_url="https://target.example.com") as client:
            await client.get("/api/things")
            await client.request(method, "/api/things/1", content=_BrokenStream())

    requests, error = await run_handler(handler, target=None, params={}, sent=sent)

    assert error == "OSError"
    assert check_requests(_FAKE, requests, non_get_reads={}) == [
        f"fake.thing.list is declared a read but sends {method} /api/things/1, "
        "whose body stream failed"
    ]


def test_a_child_call_on_another_connector_fails() -> None:
    report = RunReport(Counter(), {}, set(), [])
    report.declared = {("k8s-1.x", "k8s.node.list")}
    report.children = [("proxmox.migration.inventory", "proxmox-api-8.x", "k8s.node.list")]

    assert unexpected_children(report) == [
        "proxmox.migration.inventory calls k8s.node.list on proxmox-api-8.x, "
        "which is no declared read of that connector"
    ]


def test_the_allowed_graphql_documents_are_queries() -> None:
    first_words = [document.split(None, 1)[0] for document in PROJECT_VIEW_DOCUMENTS]
    assert first_words == ["query", "query"], "the project_view template is no longer a query"


@pytest.mark.parametrize("broken", [True, False])
@pytest.mark.asyncio
async def test_a_read_that_sends_only_a_login_is_judged(
    sent: list[SentRequest], monkeypatch: pytest.MonkeyPatch, broken: bool
) -> None:
    async def handler(operator: Operator, target: Any, params: dict[str, Any]) -> None:
        async with httpx.AsyncClient(base_url="https://target.example.com") as client:
            with login_request():
                await client.post("/login", content=_BrokenStream() if broken else b"{}")

    async def only_this_read() -> list[DeclaredRead]:
        return [DeclaredRead("fake", "k8s.node.list", "fake.handler", {}, connector_id=_K8S)]

    monkeypatch.setattr(f"{__name__}.declared_reads", only_this_read)
    monkeypatch.setattr(f"{__name__}.import_handler", lambda _ref: handler)
    _reads, report = await run_every_declared_read(sent)

    assert report.classes == {(_K8S, "k8s.node.list"): "not reached"}
    assert report.problems == (
        ["k8s.node.list is declared a read but sends POST /login, whose body stream failed"]
        if broken
        else []
    )


def test_a_read_in_two_classes_or_in_none_fails() -> None:
    first = DeclaredRead("fake", "fake.a.list", "fake.handler", {}, connector_id="fake-1.x")
    second = DeclaredRead("fake", "fake.b.list", "fake.handler", {}, connector_id="fake-1.x")
    report = RunReport(Counter(), {}, set(), [])
    report.class_log = [
        (("fake-1.x", "fake.a.list"), "checked"),
        (("fake-1.x", "fake.a.list"), "not reached"),
    ]

    assert class_problems([first, second], report) == [
        "fake.a.list (fake-1.x) is in a class 2 times",
    ]
    report.class_log = [(("fake-1.x", "fake.a.list"), "checked")]
    assert class_problems([first, second], report) == [
        "2 declared reads, but the classes count {'checked': 1}",
        "fake.b.list (fake-1.x) is in no class",
    ]


def test_a_read_that_only_calls_steps_needs_covered_declared_read_steps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def surface(op_id: str) -> tuple[GovernedSubopSurface, ...]:
        if op_id == "proxmox.migration.inventory":
            return (GovernedSubopSurface(connector_id="proxmox-api-8.x", sub_op_ids=("x.write",)),)
        if op_id == "k8s.migration.inventory":
            return (GovernedSubopSurface(connector_id=_K8S, sub_op_ids=("k8s.node.list",)),)
        return ()

    monkeypatch.setattr(f"{__name__}.governed_subops_for", surface)
    report = RunReport(Counter(), {}, set(), [])
    report.declared = {(_K8S, "k8s.node.list")}

    assert step_problems(report) == [
        "k8s.migration.inventory declares the step k8s.node.list, which this test does not cover",
        "proxmox.migration.inventory declares the step x.write, which is no declared read",
    ]
