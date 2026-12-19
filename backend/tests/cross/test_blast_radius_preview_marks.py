# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "what else is affected" mark of a preview builder tells the truth.

A builder registered with ``blast_radius=True`` says that it gives the
``blast_radius`` block. MEHO trusts the mark before a ``destructive`` call may
wait for approval. This file checks:

* the marked op ids are exactly the built-in ``destructive`` op ids;
* each marked builder gives a valid block when it runs with the examples of
  its operation, against a faked read of the target;
* every unmarked built-in builder gives a preview, and none of them gives a
  valid block: each one runs with its examples, the params it needs and a
  faked read of the target or a stored record;
* only the code that registers a builder sets or clears the mark, and a
  builder that fails for one call does not change it.

Each family fakes only its narrowest read: the connector's own command or
GET method. A builder that reads MEHO's own database reads a row the test
stores. The real code that builds the block runs. No network.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Final
from unittest.mock import AsyncMock

import pytest
import yaml
from kubernetes_asyncio.client import (
    V1Container,
    V1CronJob,
    V1CronJobSpec,
    V1EnvFromSource,
    V1JobSpec,
    V1JobTemplateSpec,
    V1ObjectMeta,
    V1Pod,
    V1PodSpec,
    V1PodTemplateSpec,
    V1Secret,
    V1SecretEnvSource,
)
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.realm_users import RealmUser
from meho_backplane.connectors.argocd.connector import ArgoCdConnector
from meho_backplane.connectors.azure.connector import AzureConnector
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.bind9.connector import Bind9Connector
from meho_backplane.connectors.freeipa.connector import FreeipaConnector
from meho_backplane.connectors.harbor.connector import HarborConnector
from meho_backplane.connectors.keycloak.connector import KeycloakConnector
from meho_backplane.connectors.kubernetes.connector import KubernetesConnector
from meho_backplane.connectors.linux.connector import LinuxSshConnector
from meho_backplane.connectors.pfsense.connector import PfSenseConnector
from meho_backplane.connectors.windows_dns.connector import WindowsDnsConnector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationPolicyOverride, Target
from meho_backplane.operations import _preview
from meho_backplane.operations._preview import (
    BLAST_RADIUS_KEY,
    PreviewContext,
    blast_radius_missing_reason,
    build_proposed_effect,
    has_blast_radius_preview,
    register_preview_builder,
)
from meho_backplane.operations.typed_register import run_typed_op_registrars
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view

_TENANT_ID: Final[uuid.UUID] = uuid.UUID(int=7881)

#: How long one builder may run before the test stops it.
_BUILDER_TIME_LIMIT_S: Final[float] = 10.0

#: A made-up op id for the tests of the mark itself.
_MADE_UP_OP: Final[str] = "example.thing.delete"


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The env :class:`Settings` needs (the registrars read :func:`get_settings`)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def own_builder_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give the test copies of the builder table and the mark set.

    The module looks both up by name at call time, so the process-wide table
    and set stay as they were when the test ends.
    """
    monkeypatch.setattr(_preview, "_PREVIEW_BUILDERS", dict(_preview._PREVIEW_BUILDERS))
    monkeypatch.setattr(_preview, "_BLAST_RADIUS_PREVIEWS", set(_preview._BLAST_RADIUS_PREVIEWS))


# ---------------------------------------------------------------------------
# The registry, the example params and the run of one builder
# ---------------------------------------------------------------------------


def _stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


async def _built_in_descriptors() -> dict[str, EndpointDescriptor]:
    """Run every typed-op registrar; give each built-in descriptor by op id."""
    await run_typed_op_registrars(embedding_service=_stub_embedding_service())
    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id.is_(None),
                    EndpointDescriptor.source_kind.in_(("typed", "composite")),
                )
            )
        ).all()
    return {row.op_id: row for row in rows}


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


def example_params(schema: Mapping[str, Any]) -> dict[str, Any]:
    """The first example of *schema*, with placeholders replaced and required fields filled.

    The same rule as ``example_params`` in ``test_declared_reads_send_no_change``.
    """
    examples = schema.get("examples") or [{}]
    params: dict[str, Any] = _filled(examples[0], schema)
    fields = schema.get("properties", {})
    for name in schema.get("required", []):
        params.setdefault(name, _plain_value(fields.get(name, {})))
    return params


def _operator() -> Operator:
    return Operator(
        sub="blast-radius-mark-test",
        name="Blast Radius Mark Test",
        email=None,
        raw_jwt="<blast-radius-mark-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _target(
    product: str, *, host: str = "target.example.com", extras: dict[str, Any] | None = None
) -> Target:
    """A target that is never stored."""
    return Target(
        id=uuid.uuid4(),
        tenant_id=_TENANT_ID,
        name=f"{product}-example",
        product=product,
        host=host,
        port=443,
        secret_ref=f"fake:targets/{product}",
        auth_model="shared_service_account",
        verify_tls=True,
        aliases=[],
        extras=extras or {},
    )


def _stand_in_descriptor(op_id: str) -> EndpointDescriptor:
    """A descriptor that is never stored, for a builder whose op has no built-in row."""
    return EndpointDescriptor(op_id=op_id, source_kind="typed", parameter_schema={})


async def _effect(
    descriptor: EndpointDescriptor,
    connector: Connector | None,
    target: Target | None,
    params: dict[str, Any],
) -> dict[str, Any] | None:
    """Run the registered builder the way the approval request runs it."""
    ctx = PreviewContext(
        descriptor=descriptor,
        connector_instance=connector,
        operator=_operator(),
        target=target,
        params=params,
        connector_id=f"{descriptor.impl_id}-{descriptor.version}",
        agent_preview=False,
    )
    with bound_target_view(WHOLE_TENANT):
        return await asyncio.wait_for(build_proposed_effect(ctx), _BUILDER_TIME_LIMIT_S)


def _with_block_on_top(effect: dict[str, Any] | None) -> dict[str, Any] | None:
    """*effect* with the block of its ``preview`` moved to the top, as the dispatcher does.

    The dispatcher's ``_build_proposed_effect`` lifts ``preview["blast_radius"]``
    to the top level before the check reads it.
    """
    if effect is None:
        return None
    body = effect.get("preview")
    if isinstance(body, dict) and body.get(BLAST_RADIUS_KEY) is not None:
        return {**effect, BLAST_RADIUS_KEY: body[BLAST_RADIUS_KEY]}
    return effect


# ---------------------------------------------------------------------------
# The fakes: the narrowest read of each family
# ---------------------------------------------------------------------------


def _proc(stdout: str) -> SimpleNamespace:
    return SimpleNamespace(stdout=stdout, stderr="", exit_status=0)


def _fake_run_command(
    monkeypatch: pytest.MonkeyPatch, cls: type[Connector], answer: Callable[[str], str]
) -> None:
    """Answer the connector's remote command with ``answer(cmd)``."""

    async def run_command(_self: Any, _target: Any, cmd: str, **_kwargs: Any) -> SimpleNamespace:
        return _proc(answer(cmd))

    monkeypatch.setattr(cls, "_run_command", run_command)


def _bind9(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> Connector:
    """``named-checkconf -p`` names the zone; only the sudo read gives the zonefile.

    A plain ``cat`` as the sign-in user is refused, as on a server whose
    zone files only root and the ``bind`` group can read. The delete reads
    the file with sudo, so its preview must too.
    """
    checkconf = 'zone "example.com" {\n\ttype master;\n\tfile "/etc/bind/db.example.com";\n};\n'
    host = str(params["fqdn"]).removesuffix(".example.com")
    zonefile = (
        "$TTL 3600\n"
        "@ IN SOA ns1.example.com. admin.example.com. ( 2026120101 3600 600 604800 86400 )\n"
        "@ IN NS ns1.example.com.\n"
        "ns1 IN A 192.0.2.1\n"
        f"{host} IN A 192.0.2.20\n"
        f"{host} IN AAAA 2001:db8::20\n"
    )

    def answer(cmd: str) -> str:
        if cmd.startswith("named-checkconf"):
            return checkconf
        raise AssertionError(f"unexpected bind9 command {cmd!r}")

    async def resolve_secret(_self: Any, _target: Any, _operator: Any = None) -> dict[str, str]:
        return {"username": "dns-admin", "password": "made-up-sudo-value"}  # NOSONAR

    async def remote_bash_with_sudo(_self: Any, _target: Any, script: str, **_kw: Any) -> Any:
        assert "flock -s" in script, f"unexpected bind9 sudo script {script!r}"
        return _proc(zonefile)

    _fake_run_command(monkeypatch, Bind9Connector, answer)
    monkeypatch.setattr(Bind9Connector, "_resolve_secret", resolve_secret)
    monkeypatch.setattr(Bind9Connector, "_remote_bash_with_sudo", remote_bash_with_sudo)
    return Bind9Connector()


def _pfsense(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> Connector:
    """``cat /cf/conf/config.xml`` gives a config with the object the params name."""
    tracker = params.get("tracker", "1585165239")
    ridentifier = params.get("ridentifier", "100000001")
    alias = params.get("name", "example")
    member = params.get("value", "192.0.2.30")
    network = params.get("network", "198.51.100.0/24")
    config = (
        "<pfsense>"
        "<interfaces><wan><ipaddr>192.0.2.1</ipaddr></wan>"
        "<lan><ipaddr>203.0.113.1</ipaddr></lan></interfaces>"
        f"<aliases><alias><name>{alias}</name><type>host</type>"
        f"<address>{member} 192.0.2.31</address><descr>web</descr></alias></aliases>"
        f"<staticroutes><route><network>{network}</network><gateway>{alias}</gateway>"
        "<descr>lab net</descr></route></staticroutes>"
        f"<gateways><gateway_item><name>{alias}</name><interface>lan</interface>"
        "<gateway>203.0.113.254</gateway><descr>gw</descr></gateway_item></gateways>"
        f"<nat><rule><tracker>{tracker}</tracker><interface>wan</interface>"
        "<protocol>tcp</protocol><target>192.0.2.10</target><local-port>443</local-port>"
        "<destination><network>wanip</network><port>443</port></destination>"
        "<descr>web fwd</descr></rule></nat>"
        f"<filter><rule><tracker>{ridentifier}</tracker><type>block</type>"
        "<interface>lan</interface><ipprotocol>inet</ipprotocol>"
        "<source><address>10.1.0.0/24</address></source>"
        "<destination><address>10.2.0.0/24</address></destination>"
        "<descr>fence</descr></rule></filter>"
        "</pfsense>"
    )

    def answer(cmd: str) -> str:
        if cmd == "cat /cf/conf/config.xml":
            return config
        raise AssertionError(f"unexpected pfSense command {cmd!r}")

    _fake_run_command(monkeypatch, PfSenseConnector, answer)
    return PfSenseConnector()


def _linux_packages(monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> Connector:
    """The pending-updates read gives one security update of ``openssl`` on an apt host."""
    answer = (
        "===MEHO_PKG_MANAGER=apt===\n"
        "===MEHO_PKG_SECTION=upgrades===\n"
        "Listing...\n"
        "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 "
        "[upgradable from: 3.0.2-0ubuntu1.15]\n"
        "===MEHO_PKG_SECTION=installed===\n"
        "ii \topenssl\t3.0.2-0ubuntu1.15\tamd64\n"
        "===MEHO_PKG_SECTION=reboot===\n"
        "no\n"
    )
    _fake_run_command(monkeypatch, LinuxSshConnector, lambda _cmd: answer)
    return LinuxSshConnector()


def _windns(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> Connector:
    """The PowerShell read of the record set answers with one value."""
    row = f'{{"type": "{params["type"]}", "rdata": "192.0.2.40"}}'
    answer = f'{{"ok": true, "rows": [{row}], "total": 1}}'
    _fake_run_command(monkeypatch, WindowsDnsConnector, lambda _cmd: answer)
    return WindowsDnsConnector()


def _azure(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> Connector:
    """The Resource Manager GET of the record set answers with the version the params name."""
    record_set = {
        "id": f"/dnsZones/{params['zone']}/{params['record_type']}/{params['name']}",
        "etag": params.get("etag") or "example-etag",
        "name": params["name"],
        "type": f"Microsoft.Network/dnsZones/{params['record_type']}",
        "properties": {
            "fqdn": f"{params['name']}.{params['zone']}.",
            "TTL": 300,
            "provisioningState": "Succeeded",
            "ARecords": [{"ipv4Address": "198.51.100.77"}],
        },
    }

    async def arm_get(_self: Any, _target: Any, _path: str, **_kwargs: Any) -> dict[str, Any]:
        return record_set

    monkeypatch.setattr(AzureConnector, "arm_get", arm_get)
    return AzureConnector()


class _FakeKubeApi:
    """A Kubernetes API client that answers each read from a table of URL templates."""

    client_side_validation = False

    def __init__(self, answers: Mapping[str, Any]) -> None:
        self._answers = answers

    def select_header_accept(self, accepts: list[str]) -> str:
        return accepts[0]

    async def call_api(self, resource_path: str, method: str, *_args: Any, **_kwargs: Any) -> Any:
        assert method == "GET", f"the preview sent {method} {resource_path}"
        return self._answers.get(resource_path, SimpleNamespace(items=[]))


def _fake_kube_api(monkeypatch: pytest.MonkeyPatch, answers: Mapping[str, Any]) -> Connector:
    api = _FakeKubeApi(answers)

    async def get_api_client(_self: Any, _target: Any, _operator: Any) -> _FakeKubeApi:
        return api

    monkeypatch.setattr(KubernetesConnector, "_get_api_client", get_api_client)
    return KubernetesConnector()


def _k8s_finalizer(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> Connector:
    """The object is being deleted and still has the finalizer the params name."""
    stuck = {
        "kind": "Example",
        "metadata": {
            "name": params["name"],
            "deletionTimestamp": "2026-12-01T00:00:00Z",
            "finalizers": [params["finalizer"]],
        },
    }
    root = "/apis/{group}/{version}" if params["group"] else "/api/{version}"
    path = f"{root}/namespaces/{{namespace}}/{{plural}}/{{name}}"
    return _fake_kube_api(monkeypatch, {path: stuck})


def _k8s_secret(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> Connector:
    """The Secret exists, and one Pod reads it."""
    secret = V1Secret(type="Opaque", data={"password": "c2VjcmV0"})
    pod = V1Pod(
        metadata=V1ObjectMeta(name="web"),
        spec=V1PodSpec(
            containers=[
                V1Container(
                    name="app",
                    env_from=[V1EnvFromSource(secret_ref=V1SecretEnvSource(name=params["name"]))],
                )
            ]
        ),
    )
    return _fake_kube_api(
        monkeypatch,
        {
            "/api/v1/namespaces/{namespace}/secrets/{name}": secret,
            "/api/v1/namespaces/{namespace}/pods": SimpleNamespace(items=[pod]),
        },
    )


_KC_REALM: Final[str] = "example"
_KC_USER_ID: Final[str] = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
_KC_GROUP_ID: Final[str] = "77777777-7777-7777-7777-777777777777"
_KC_CLIENT_ID: Final[str] = "cccccccc-cccc-cccc-cccc-cccccccccccc"


def _keycloak(monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> Connector:
    """The connector's two admin GET methods answer from one table of paths."""
    base = f"/admin/realms/{_KC_REALM}"
    answers: dict[str, Any] = {
        base: {"realm": _KC_REALM, "id": "realm-id-1", "enabled": True},
        f"{base}/users/count": 3,
        f"{base}/groups/count": {"count": 1},
        f"{base}/clients": [
            {
                "clientId": "old-client",
                "id": _KC_CLIENT_ID,
                "enabled": True,
                "publicClient": False,
                "serviceAccountsEnabled": True,
            }
        ],
        f"{base}/users": [{"username": "old-user", "id": _KC_USER_ID, "enabled": True}],
        f"{base}/users/{_KC_USER_ID}": {"username": "old-user", "id": _KC_USER_ID},
        f"{base}/users/{_KC_USER_ID}/groups": [{"name": "staff", "path": "/staff"}],
        f"{base}/users/{_KC_USER_ID}/credentials": [
            {"id": "cred-1", "type": "password"},
            {"id": "cred-2", "type": "otp"},
        ],
        f"{base}/groups": [{"name": "old-group", "id": _KC_GROUP_ID, "path": "/old-group"}],
        f"{base}/groups/{_KC_GROUP_ID}": {
            "name": "old-group",
            "id": _KC_GROUP_ID,
            "path": "/old-group",
            "subGroupCount": 0,
        },
        f"{base}/groups/{_KC_GROUP_ID}/members": [{"username": "old-user"}],
    }

    async def admin_get(_self: Any, _target: Any, path: str, **_kwargs: Any) -> Any:
        if path not in answers:
            raise AssertionError(f"unexpected Keycloak read {path!r}")
        return answers[path]

    monkeypatch.setattr(KeycloakConnector, "_get_admin_json", admin_get)
    monkeypatch.setattr(KeycloakConnector, "_get_admin_list", admin_get)
    return KeycloakConnector()


def _harbor(_monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> Connector:
    """The builder reads the params only; it needs the connector, not a read."""
    return HarborConnector()


def _no_connector(_monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> None:
    """The builder reads the params only and needs no connector."""
    return None


def _argocd(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> Connector:
    """The GETs of the Application, its resource tree and the project list answer."""
    project = params.get("project")
    metadata = project.get("metadata") if isinstance(project, dict) else None
    project_name = metadata.get("name") if isinstance(metadata, dict) else "example"
    spec = {"project": "default", "source": {"repoURL": "https://git.example.com/app.git"}}

    async def get_json(_self: Any, _target: Any, path: str, **_kwargs: Any) -> dict[str, Any]:
        if path.endswith("/resource-tree"):
            return {"nodes": [{"group": "apps", "kind": "Deployment", "name": "web"}]}
        if path == "/api/v1/projects":
            return {"items": [{"metadata": {"name": project_name}, "spec": {"sourceRepos": []}}]}
        if path.startswith("/api/v1/applications/"):
            return {"metadata": {"name": params.get("name")}, "spec": spec}
        raise AssertionError(f"unexpected ArgoCD read {path!r}")

    monkeypatch.setattr(ArgoCdConnector, "_get_json", get_json)
    return ArgoCdConnector()


def _freeipa(monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> Connector:
    """Each IPA read command answers with one entry that has members."""
    entries: dict[str, Any] = {
        "host_show": {"memberof_hostgroup": ["webservers"]},
        "user_show": {"memberof_group": ["staff"], "memberof_role": ["helpdesk"]},
        "role_show": {"member_user": ["old-user"]},
        "hbacrule_find": [{"cn": ["allow_all"]}, {"cn": ["admins_ssh"]}],
    }

    async def call(_self: Any, _target: Any, _operator: Any, command: str, *_a: Any) -> Any:
        if command not in entries:
            raise AssertionError(f"unexpected FreeIPA command {command!r}")
        return SimpleNamespace(result={"result": entries[command]})

    monkeypatch.setattr(FreeipaConnector, "call", call)
    return FreeipaConnector()


def _k8s_cronjob(monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> Connector:
    """The CronJob exists, with one container in its job template."""
    cronjob = V1CronJob(
        metadata=V1ObjectMeta(name="nightly"),
        spec=V1CronJobSpec(
            schedule="0 2 * * *",
            job_template=V1JobTemplateSpec(
                spec=V1JobSpec(
                    template=V1PodTemplateSpec(
                        spec=V1PodSpec(containers=[V1Container(name="job", image="busybox")])
                    )
                )
            ),
        ),
    )
    path = "/apis/batch/v1/namespaces/{namespace}/cronjobs/{name}"
    return _fake_kube_api(monkeypatch, {path: cronjob})


def _k8s_apply(monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> Connector:
    """The server-side dry run answers with the identity of each document.

    The same stand-in as ``test_operations_preview_k8s_apply_echo``.
    """

    async def dry_run(
        _connector: Any, _target: Any, _operator: Any, params: dict[str, Any]
    ) -> dict[str, Any]:
        docs = [doc for doc in yaml.safe_load_all(params["manifest"]) if doc]
        applied = [
            {
                "api_version": doc["apiVersion"],
                "kind": doc["kind"],
                "name": (doc.get("metadata") or {}).get("name"),
                "namespace": (doc.get("metadata") or {}).get("namespace"),
                "resource_version": None,
                "uid": "u-1",
            }
            for doc in docs
        ]
        return {"dry_run": True, "applied": applied, "total": len(applied)}

    monkeypatch.setattr(
        "meho_backplane.connectors.kubernetes.ops_write_dangerous.k8s_apply", dry_run
    )
    return KubernetesConnector()


Setup = Callable[[pytest.MonkeyPatch, dict[str, Any]], Connector | None]


def _setting_on(name: str) -> Setup:
    """The builder needs the switch *name* on, and no connector.

    The loop that runs the builders clears the cached settings after each
    one, so the switch is on for this builder only.
    """

    def setup(monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> None:
        monkeypatch.setenv(name, "true")
        get_settings.cache_clear()

    return setup


def _realm_user(monkeypatch: pytest.MonkeyPatch, _params: dict[str, Any]) -> None:
    """The look-up of the person in MEHO's sign-in realm finds one person of the tenant."""

    async def find_in_tenant(*_args: Any, **_kwargs: Any) -> RealmUser:
        return RealmUser(id=_REALM_USER_ID, username="old-user")

    monkeypatch.setattr("meho_backplane.connectors.tools.ops._find_in_tenant", find_in_tenant)


#: Records in MEHO's own database that some builders read. The test stores
#: them first, then runs the builders: a target, and an override of the risk
#: level of one built-in operation.
_STORED_TARGET_ID: Final[uuid.UUID] = uuid.UUID(int=7882)
_STORED_TARGET_NAME: Final[str] = "stored-example"
_OVERRIDDEN_CONNECTOR: Final[str] = "k8s-1.x"
_OVERRIDDEN_OP: Final[str] = "k8s.cronjob.run"
_REALM_USER_ID: Final[str] = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
_ISSUER: Final[str] = "https://keycloak.test/realms/meho"


async def _store_records() -> None:
    """Store the target and the override that some builders read."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            Target(
                id=_STORED_TARGET_ID,
                tenant_id=_TENANT_ID,
                name=_STORED_TARGET_NAME,
                product="example",
                host="target.example.com",
            )
        )
        session.add(
            OperationPolicyOverride(
                tenant_id=_TENANT_ID,
                product="k8s",
                version="1.x",
                impl_id="k8s",
                op_id=_OVERRIDDEN_OP,
                set_by_sub="blast-radius-mark-test",
                requires_approval=True,
            )
        )


@dataclass(frozen=True)
class BuilderCase:
    """How one builder runs: the fake, the target, and the params it needs beyond the examples."""

    setup: Setup
    target: Target
    params: Mapping[str, Any]


_KC_TARGET: Final[Target] = _target(
    "keycloak", extras={"managed_realm": _KC_REALM, "admin_realm": "master"}
)
_AZURE_TARGET: Final[Target] = _target(
    "azure",
    host="management.azure.com",
    extras={"subscription_id": "11111111-0000-0000-0000-00000000e001"},
)

#: op id -> how its builder runs. One row per marked op.
MARKED_CASES: Final[Mapping[str, BuilderCase]] = {
    "azure.network.dns.recordset.delete": BuilderCase(_azure, _AZURE_TARGET, {}),
    "bind9.record.delete": BuilderCase(
        _bind9, _target("bind9"), {"fqdn": "web.example.com", "type": "A"}
    ),
    "bind9.record.remove": BuilderCase(_bind9, _target("bind9"), {"fqdn": "web.example.com"}),
    "harbor.robot.delete": BuilderCase(_harbor, _target("harbor"), {}),
    "k8s.finalizer.remove": BuilderCase(_k8s_finalizer, _target("kubernetes"), {}),
    "k8s.secret.delete": BuilderCase(_k8s_secret, _target("kubernetes"), {}),
    "keycloak.client.delete": BuilderCase(_keycloak, _KC_TARGET, {"client_id": "old-client"}),
    "keycloak.group.delete": BuilderCase(_keycloak, _KC_TARGET, {"name": "old-group"}),
    "keycloak.realm.delete": BuilderCase(_keycloak, _KC_TARGET, {}),
    "keycloak.user.delete": BuilderCase(_keycloak, _KC_TARGET, {"username": "old-user"}),
    "linux.packages.upgrade": BuilderCase(
        _linux_packages, _target("linux"), {"packages": ["openssl"]}
    ),
    "pfsense.alias.delete": BuilderCase(_pfsense, _target("pfsense"), {}),
    "pfsense.alias.member.remove": BuilderCase(_pfsense, _target("pfsense"), {}),
    "pfsense.filter.rule.delete": BuilderCase(
        _pfsense, _target("pfsense"), {"ridentifier": "100000001"}
    ),
    "pfsense.gateway.delete": BuilderCase(_pfsense, _target("pfsense"), {}),
    "pfsense.nat.delete": BuilderCase(_pfsense, _target("pfsense"), {"tracker": "1585165239"}),
    "pfsense.route.static.delete": BuilderCase(
        _pfsense, _target("pfsense"), {"network": "198.51.100.0/24"}
    ),
    # The two builders read the stored target, like ``targets.update``.
    "targets.mark_high_risk": BuilderCase(
        _no_connector, _target("example"), {"target_id": str(_STORED_TARGET_ID)}
    ),
    "targets.unmark_high_risk": BuilderCase(
        _no_connector,
        _target("example"),
        {"target_id": str(_STORED_TARGET_ID), "reason": "the system is a plain test box"},
    ),
    "vault.kv.metadata.delete": BuilderCase(_no_connector, _target("vault"), {}),
    "windns.record.remove": BuilderCase(_windns, _target("windns"), {"type": "A"}),
}


#: op id -> how an unmarked builder that reads its target runs. An unmarked
#: builder that is not here runs with its examples and no connector.
UNMARKED_CASES: Final[Mapping[str, BuilderCase]] = {
    "argocd.app.delete": BuilderCase(_argocd, _target("argocd"), {}),
    "argocd.app.set": BuilderCase(_argocd, _target("argocd"), {}),
    "argocd.appproject.update": BuilderCase(
        _argocd,
        _target("argocd"),
        {"project": {"metadata": {"name": "team-a"}, "spec": {"sourceRepos": ["*"]}}},
    ),
    "azure.network.dns.recordset.upsert": BuilderCase(_azure, _AZURE_TARGET, {}),
    "freeipa.hbacrule.disable": BuilderCase(_freeipa, _target("freeipa"), {}),
    "freeipa.host.delete": BuilderCase(_freeipa, _target("freeipa"), {}),
    "freeipa.role.delete": BuilderCase(_freeipa, _target("freeipa"), {}),
    "freeipa.role.member.add": BuilderCase(_freeipa, _target("freeipa"), {}),
    "freeipa.user.delete": BuilderCase(_freeipa, _target("freeipa"), {}),
    "k8s.apply": BuilderCase(
        _k8s_apply,
        _target("kubernetes"),
        {"manifest": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\n"},
    ),
    "k8s.cronjob.run": BuilderCase(_k8s_cronjob, _target("kubernetes"), {}),
    # The schema example path and patch are not ones the op accepts.
    "rke2.node.config.update": BuilderCase(
        _no_connector,
        _target("rke2"),
        {"path": "/etc/rancher/rke2/config.yaml", "patch": {"debug": True}, "semantics": "merge"},
    ),
    "secret.move": BuilderCase(
        _no_connector,
        _target("example"),
        {"from": "vault:secret/db/old#password", "to": "vault:secret/db/new#password"},
    ),
    "keycloak.user.credential.delete": BuilderCase(
        _keycloak, _KC_TARGET, {"username": "old-user", "credential_type": "otp"}
    ),
    # The four policy ops run with a stand-in row and these params.
    "policy.apply": BuilderCase(
        _no_connector,
        _target("example"),
        {"scope": "tenant", "file": "policy: v1\nclassifications: []\n"},
    ),
    "policy.classify": BuilderCase(
        _no_connector,
        _target("example"),
        {"match": {"op": _OVERRIDDEN_OP}, "category": "network"},
    ),
    "policy.op_edit": BuilderCase(
        _no_connector,
        _target("example"),
        {
            "connector_id": _OVERRIDDEN_CONNECTOR,
            "op_id": _OVERRIDDEN_OP,
            "tenant_id": str(_TENANT_ID),
            "requires_approval": True,
            "reason": "every call waits for approval",
        },
    ),
    "policy.op_remove_override": BuilderCase(
        _no_connector,
        _target("example"),
        {
            "connector_id": _OVERRIDDEN_CONNECTOR,
            "op_id": _OVERRIDDEN_OP,
            "override_tenant_id": str(_TENANT_ID),
            "reason": "the risk level of the table is right",
        },
    ),
    "spaces.import": BuilderCase(
        _setting_on("SPACES_ENABLED"),
        _target("example"),
        {
            "manifest": {
                "environments": [
                    {
                        "name": "lab-a",
                        "targets": [_STORED_TARGET_NAME],
                        "owner": {"issuer": _ISSUER, "subject": "owner-a"},
                    }
                ],
                "people": [{"issuer": _ISSUER, "subject": "owner-a"}],
            },
            "only": ["lab-a"],
            "reason": "first load",
        },
    ),
    "targets.remove": BuilderCase(
        _no_connector, _target("example"), {"target_id": str(_STORED_TARGET_ID)}
    ),
    "targets.update": BuilderCase(
        _no_connector,
        _target("example"),
        {"target_id": str(_STORED_TARGET_ID), "host": "new.example.com"},
    ),
    "tools.sign_out": BuilderCase(_realm_user, _target("example"), {"user": "old-user"}),
}


# ---------------------------------------------------------------------------
# 1. Every marked builder gives the block when it runs
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_marked_ops_are_the_destructive_ops_and_each_gives_the_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The marks match the ``destructive`` ops, and each marked builder gives a valid block."""
    descriptors = await _built_in_descriptors()
    destructive = {op_id for op_id, row in descriptors.items() if row.safety_level == "destructive"}
    marked = set(_preview._BLAST_RADIUS_PREVIEWS)

    assert destructive, "no destructive op is registered; the check would pass without a test"
    assert marked == destructive, (
        f"destructive ops without the mark: {sorted(destructive - marked)}; "
        f"marked ops that are not destructive built-in ops: {sorted(marked - destructive)}"
    )
    assert set(MARKED_CASES) == marked, (
        "every marked op needs one row in MARKED_CASES, and only those: "
        f"missing {sorted(marked - set(MARKED_CASES))}, extra {sorted(set(MARKED_CASES) - marked)}"
    )

    await _store_records()
    problems: dict[str, str] = {}
    for op_id in sorted(marked):
        descriptor = descriptors[op_id]
        case = MARKED_CASES[op_id]
        params = {**example_params(descriptor.parameter_schema or {}), **case.params}
        with monkeypatch.context() as patch:
            connector = case.setup(patch, params)
            effect = await _effect(descriptor, connector, case.target, params)
        reason = blast_radius_missing_reason(_with_block_on_top(effect))
        if reason is not None:
            problems[op_id] = reason
    assert not problems, f"marked builders that gave no valid block: {problems}"


# ---------------------------------------------------------------------------
# 2. No builder gives the block without the mark
# ---------------------------------------------------------------------------


_NO_CONNECTOR_CASE: Final[BuilderCase] = BuilderCase(_no_connector, _target("example"), {})


@dataclass(frozen=True)
class UnmarkedRun:
    """What the unmarked builders gave: a valid block, or no preview with the reason."""

    gives_block: list[str]
    no_preview: dict[str, str]


async def _run_unmarked_builders(
    monkeypatch: pytest.MonkeyPatch,
    descriptors: Mapping[str, EndpointDescriptor],
    marked: set[str],
) -> UnmarkedRun:
    """Run every builder that is not in *marked* with its fake and its examples.

    The records some builders read are stored first. A builder that returns
    nothing, gives the "preview failed" marker or raises counts as "no
    preview", with the reason. It never counts as "no block".
    """
    await _store_records()
    run = UnmarkedRun(gives_block=[], no_preview={})
    for op_id in sorted(set(_preview._PREVIEW_BUILDERS) - marked):
        descriptor = descriptors.get(op_id) or _stand_in_descriptor(op_id)
        case = UNMARKED_CASES.get(op_id) or MARKED_CASES.get(op_id) or _NO_CONNECTOR_CASE
        params = {**example_params(descriptor.parameter_schema or {}), **case.params}
        error: str | None = None
        effect: dict[str, Any] | None = None
        with monkeypatch.context() as patch:
            connector = case.setup(patch, params)
            try:
                effect = await _effect(descriptor, connector, case.target, params)
            except Exception as exc:
                error = f"raised {type(exc).__name__}: {exc}"
        # A switch that a fake turns on is on for its own builder only.
        get_settings.cache_clear()
        if error is not None:
            run.no_preview[op_id] = error
        elif effect is None:
            run.no_preview[op_id] = "the builder returned no preview"
        elif effect.get("preview_unavailable") is True:
            run.no_preview[op_id] = f"the preview failed: {effect.get('preview_error')}"
        elif blast_radius_missing_reason(_with_block_on_top(effect)) is None:
            run.gives_block.append(op_id)
    return run


@pytest.mark.asyncio
async def test_every_unmarked_built_in_builder_gives_a_preview_without_the_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each unmarked builder returns its preview, and no preview has a valid block."""
    descriptors = await _built_in_descriptors()
    marked = set(_preview._BLAST_RADIUS_PREVIEWS)
    unmarked = set(_preview._PREVIEW_BUILDERS) - marked
    assert unmarked, "no unmarked builder is registered; the check would pass without a test"
    extra = sorted(set(UNMARKED_CASES) - unmarked)
    assert not extra, f"UNMARKED_CASES names ops without an unmarked builder: {extra}"

    run = await _run_unmarked_builders(monkeypatch, descriptors, marked)

    assert not run.no_preview, (
        f"builders that gave no preview: {run.no_preview}. Give each one the fake, the stored "
        "record or the params it needs in UNMARKED_CASES."
    )
    assert not run.gives_block, (
        f"builders that give the block but have no mark: {run.gives_block}. Register them with "
        "register_preview_builder(..., blast_radius=True)."
    )


@pytest.mark.asyncio
async def test_the_check_finds_a_builder_whose_mark_is_taken_away(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the mark of ``k8s.secret.delete`` taken away, the check names its builder."""
    descriptors = await _built_in_descriptors()
    marked = set(_preview._BLAST_RADIUS_PREVIEWS)
    assert "k8s.secret.delete" in marked

    run = await _run_unmarked_builders(monkeypatch, descriptors, marked - {"k8s.secret.delete"})

    assert "k8s.secret.delete" in run.gives_block, run.no_preview.get("k8s.secret.delete")


async def _valid_block_builder(ctx: PreviewContext) -> dict[str, Any] | None:
    return {
        BLAST_RADIUS_KEY: {
            "object": {"kind": "example_thing", "name": ctx.params.get("name", "old-thing")},
            "children": [],
            "irreversibility": "permanent",
        }
    }


@pytest.mark.usefixtures("own_builder_registry")
def test_only_the_registration_sets_and_clears_the_mark() -> None:
    """A builder that gives a valid block has the mark only when it is registered with it."""
    register_preview_builder(_MADE_UP_OP, _valid_block_builder)
    assert has_blast_radius_preview(_MADE_UP_OP) is False

    register_preview_builder(_MADE_UP_OP, _valid_block_builder, blast_radius=True)
    assert has_blast_radius_preview(_MADE_UP_OP) is True

    register_preview_builder(_MADE_UP_OP, _valid_block_builder)
    assert has_blast_radius_preview(_MADE_UP_OP) is False


def test_the_made_up_op_is_gone_after_the_test() -> None:
    """The fixture puts the process-wide table and set back."""
    assert _MADE_UP_OP not in _preview._PREVIEW_BUILDERS
    assert _MADE_UP_OP not in _preview._BLAST_RADIUS_PREVIEWS


# ---------------------------------------------------------------------------
# 3. A builder that fails for one call keeps its mark
# ---------------------------------------------------------------------------


async def _failing_builder(ctx: PreviewContext) -> dict[str, Any] | None:
    raise RuntimeError(f"the target of {ctx.descriptor.op_id} could not be read")


@pytest.mark.asyncio
@pytest.mark.usefixtures("own_builder_registry")
async def test_a_failed_call_does_not_change_the_mark() -> None:
    """The call has no block and says why; the mark stays set."""
    register_preview_builder(_MADE_UP_OP, _failing_builder, blast_radius=True)
    descriptor = EndpointDescriptor(
        op_id=_MADE_UP_OP, source_kind="typed", safety_level="destructive", parameter_schema={}
    )

    effect = await _effect(descriptor, None, _target("example"), {"name": "old-thing"})

    assert effect is not None and effect.get("preview_unavailable") is True
    reason = blast_radius_missing_reason(_with_block_on_top(effect))
    assert reason is not None and "could not be read" in reason
    assert has_blast_radius_preview(_MADE_UP_OP) is True
