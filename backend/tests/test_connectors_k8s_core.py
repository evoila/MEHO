# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for the G3.2-T2 (#322) K8s core inventory ops.

Coverage matrix (per Issue #322 acceptance criteria):

* :data:`KUBERNETES_OPS` exposes the three new core ops alongside the
  existing ``k8s.about``; ``register_operations`` lands all four rows
  in ``endpoint_descriptor``.
* :meth:`KubernetesConnector.k8s_namespace_list` projects every
  :class:`V1Namespace` through
  :func:`~meho_backplane.connectors.kubernetes.ops_core.namespace_row`
  and returns ``{rows, total}`` with the expected shape.
* :meth:`KubernetesConnector.k8s_node_list` projects every
  :class:`V1Node` through
  :func:`~meho_backplane.connectors.kubernetes.ops_core.node_row` --
  Ready-condition mapping, role-label derivation, internal-IP picking,
  taint flattening all covered.
* :meth:`KubernetesConnector.k8s_ls` three-way path dispatch:
  - root -> ``{namespaces, cluster_kinds}``.
  - namespace -> per-kind count via ``limit=1`` + remaining_item_count.
  - namespace/kind -> forwards through :meth:`execute` to
    ``k8s.<kind>.list``; an unregistered kind comes back as the shim's
    ``unknown_op`` envelope inside the ``result`` field.
* Pure helpers (:func:`age_seconds`, :func:`namespace_row`,
  :func:`node_row`, :func:`taint_row`) pinned against synthetic
  Kubernetes model objects.

The handle-pattern acceptance criterion ("50+ namespaces -> sample of
20 + handle returned") is **not** a unit-test target: the criterion
relies on a JSONFlux reducer that ships in a follow-on Initiative (the
v0.2 substrate's :class:`PassThroughReducer` never produces a handle).
The connector's contract is "emit raw rows + total"; the reducer's
contract is "spill set-shaped payloads". See the module docstring of
:mod:`~meho_backplane.connectors.kubernetes.ops_core` for the full
rationale.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import pytest
from kubernetes_asyncio.client.models import (
    V1CronJob,
    V1CronJobList,
    V1CronJobSpec,
    V1DaemonSet,
    V1DaemonSetList,
    V1DaemonSetSpec,
    V1JobTemplateSpec,
    V1LabelSelector,
    V1ListMeta,
    V1Namespace,
    V1NamespaceList,
    V1NamespaceStatus,
    V1Node,
    V1NodeAddress,
    V1NodeCondition,
    V1NodeList,
    V1NodeSpec,
    V1NodeStatus,
    V1NodeSystemInfo,
    V1ObjectMeta,
    V1PodTemplateSpec,
    V1StatefulSet,
    V1StatefulSetList,
    V1StatefulSetSpec,
    V1Taint,
)

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.kubernetes import (
    KUBERNETES_OPS,
    KubernetesConnector,
    KubernetesTargetLike,
)
from meho_backplane.connectors.kubernetes.ops_core import (
    CORE_OPS,
    K8S_CLUSTER_KINDS,
    K8S_NAMESPACED_KIND_LISTERS,
    age_seconds,
    namespace_row,
    node_row,
    taint_row,
)
from meho_backplane.connectors.registry import (
    clear_registry,
    register_connector,
    register_connector_v2,
)
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.settings import get_settings


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires for the DB-touching path."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _clean_kubernetes_registry() -> Iterator[None]:
    """Re-register :class:`KubernetesConnector` between tests.

    ``test_connectors_registry.py`` (alphabetically earlier) has an
    autouse ``clear_registry()``; this fixture restores the K8s entries
    that ``connectors/kubernetes/__init__.py`` would have set so the
    dispatcher's resolver finds the connector during ``execute()``
    forwarding (k8s.ls subop dispatch).
    """
    clear_registry()
    register_connector("k8s", KubernetesConnector)
    register_connector_v2(
        product="k8s",
        version="1.x",
        impl_id="k8s",
        cls=KubernetesConnector,
    )
    yield


# ---------------------------------------------------------------------------
# Target / connector fixtures
# ---------------------------------------------------------------------------


@dataclass
class _StubTarget:
    name: str
    host: str
    port: int | None
    secret_ref: str
    # Tenant-unique cache key components (#1642, security F04).
    id: object = field(default_factory=uuid4)
    tenant_id: object = field(default_factory=lambda: UUID(int=0))


_TARGET = _StubTarget(
    name="rke2-meho",
    host="rke2-meho.test.invalid",
    port=6443,
    secret_ref="k8s/rke2-meho",
)


def _stub_kubeconfig() -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": "default",
        "contexts": [{"name": "default", "context": {"cluster": "c1", "user": "u1"}}],
        "clusters": [{"name": "c1", "cluster": {"server": "https://k8s.test:6443"}}],
        "users": [{"name": "u1", "user": {"token": "stub-token"}}],
    }


def _make_connector() -> KubernetesConnector:
    async def _loader(_target: KubernetesTargetLike, _operator: Operator) -> dict[str, Any]:
        return _stub_kubeconfig()

    return KubernetesConnector(kubeconfig_loader=_loader)


def _make_operator() -> Operator:
    """Build a non-system operator carrying a non-empty ``raw_jwt``.

    G3.10-T4 (#948) added ``operator`` to every typed handler's
    signature; the injected loader here ignores it.
    """
    return Operator(
        sub="op-core-test",
        name="Core Test Operator",
        email=None,
        raw_jwt="op.core.jwt",
        tenant_id=__import__("uuid").UUID("00000000-0000-0000-0000-00000000a0a0"),
        tenant_role=TenantRole.OPERATOR,
    )


# ---------------------------------------------------------------------------
# Synthetic k8s model fixtures -- builders for the pure-helper tests
# ---------------------------------------------------------------------------


def _make_namespace(
    *,
    name: str,
    phase: str = "Active",
    created: datetime | None = None,
    labels: dict[str, str] | None = None,
) -> V1Namespace:
    return V1Namespace(
        metadata=V1ObjectMeta(
            name=name,
            creation_timestamp=created,
            labels=labels,
        ),
        status=V1NamespaceStatus(phase=phase),
    )


def _make_node(
    *,
    name: str,
    ready: str = "True",
    roles: list[str] | None = None,
    kubelet_version: str = "v1.28.5+rke2r1",
    kernel: str = "6.1.0-test",
    os_name: str = "Linux",
    internal_ip: str | None = "10.0.0.1",
    taints: list[V1Taint] | None = None,
    created: datetime | None = None,
) -> V1Node:
    role_labels: dict[str, str] = {}
    for role in roles or []:
        role_labels[f"node-role.kubernetes.io/{role}"] = ""
    addresses: list[V1NodeAddress] = []
    if internal_ip is not None:
        addresses.append(V1NodeAddress(address=internal_ip, type="InternalIP"))
    return V1Node(
        metadata=V1ObjectMeta(name=name, creation_timestamp=created, labels=role_labels),
        status=V1NodeStatus(
            conditions=[V1NodeCondition(type="Ready", status=ready)],
            node_info=V1NodeSystemInfo(
                architecture="amd64",
                boot_id="b",
                container_runtime_version="containerd://1.7",
                kernel_version=kernel,
                kube_proxy_version=kubelet_version,
                kubelet_version=kubelet_version,
                machine_id="m",
                operating_system=os_name,
                os_image="rancher/k3s",
                system_uuid="u",
            ),
            addresses=addresses,
        ),
        spec=V1NodeSpec(taints=taints or []),
    )


# ---------------------------------------------------------------------------
# Tests -- registration surface
# ---------------------------------------------------------------------------


def test_core_ops_in_kubernetes_ops_tuple() -> None:
    """``KUBERNETES_OPS`` now exposes the three core inventory ops + about."""
    op_ids = {op.op_id for op in KUBERNETES_OPS}
    assert "k8s.about" in op_ids
    assert "k8s.ls" in op_ids
    assert "k8s.namespace.list" in op_ids
    assert "k8s.node.list" in op_ids


def test_core_ops_metadata_shape() -> None:
    """Each core op declares safe / no-approval / read-only inventory tags."""
    by_id = {op.op_id: op for op in CORE_OPS}
    for op_id in ("k8s.ls", "k8s.namespace.list", "k8s.node.list"):
        op = by_id[op_id]
        assert op.safety_level == "safe"
        assert op.requires_approval is False
        assert "read-only" in op.tags
        assert op.group_key == "inventory"
        assert op.llm_instructions is not None


def test_handler_attr_resolves_to_bound_method() -> None:
    """Every core op's ``handler_attr`` points at a real async method."""
    import inspect

    for op in CORE_OPS:
        method = getattr(KubernetesConnector, op.handler_attr, None)
        assert method is not None, f"{op.op_id!r} declares missing handler {op.handler_attr!r}"
        assert inspect.iscoroutinefunction(method), (
            f"handler {op.handler_attr!r} for {op.op_id!r} must be ``async def``"
        )


# ---------------------------------------------------------------------------
# Tests -- pure helper shapes
# ---------------------------------------------------------------------------


def test_age_seconds_returns_int_or_none() -> None:
    """``age_seconds`` returns ``int`` for tz-aware datetimes and ``None`` for missing."""
    now = datetime(2026, 5, 16, 12, 0, 0, tzinfo=UTC)
    assert age_seconds(now - timedelta(seconds=10), now=now) == 10
    assert age_seconds(now - timedelta(seconds=12, milliseconds=400), now=now) == 12
    assert age_seconds(None, now=now) is None


def test_namespace_row_includes_phase_and_labels() -> None:
    """Pure mapping returns the wire dict shape."""
    now = datetime(2026, 5, 16, 12, 0, 0, tzinfo=UTC)
    ns = _make_namespace(
        name="argocd",
        phase="Active",
        created=now - timedelta(seconds=3600),
        labels={"kubernetes.io/metadata.name": "argocd"},
    )
    row = namespace_row(ns, now=now)
    assert row == {
        "name": "argocd",
        "status": "Active",
        "age_seconds": 3600,
        "labels": {"kubernetes.io/metadata.name": "argocd"},
    }


def test_namespace_row_handles_missing_labels() -> None:
    """``labels=None`` on the API object surfaces as ``{}`` on the wire."""
    ns = _make_namespace(name="default", phase="Active", labels=None)
    row = namespace_row(ns)
    assert row["labels"] == {}


def test_namespace_row_terminating_phase_surfaces_verbatim() -> None:
    """A namespace mid-deletion reports its phase, not a coerced 'Unknown'."""
    ns = _make_namespace(name="going-away", phase="Terminating")
    assert namespace_row(ns)["status"] == "Terminating"


def test_taint_row_flattens_to_string_dict() -> None:
    """Taints land as ``{key, value, effect}``."""
    taint = V1Taint(key="node-role.kubernetes.io/control-plane", value="", effect="NoSchedule")
    row = taint_row(taint)
    assert row == {
        "key": "node-role.kubernetes.io/control-plane",
        "value": "",
        "effect": "NoSchedule",
    }


def test_node_row_ready_status_mapped() -> None:
    """A ``Ready=True`` condition surfaces as ``status='Ready'``."""
    node = _make_node(name="cp-01", ready="True", roles=["control-plane", "etcd"])
    row = node_row(node)
    assert row["status"] == "Ready"
    assert row["roles"] == ["control-plane", "etcd"]  # sorted
    assert row["version"] == "v1.28.5+rke2r1"


def test_node_row_not_ready_status_mapped() -> None:
    """A ``Ready=False`` condition surfaces as ``status='NotReady'``."""
    node = _make_node(name="cp-01", ready="False")
    assert node_row(node)["status"] == "NotReady"


def test_node_row_unknown_status_when_no_ready_condition() -> None:
    """A node with no Ready condition (synthetic edge case) reports 'Unknown'."""
    node = V1Node(
        metadata=V1ObjectMeta(name="orphan"),
        status=V1NodeStatus(conditions=[V1NodeCondition(type="MemoryPressure", status="False")]),
        spec=V1NodeSpec(taints=[]),
    )
    assert node_row(node)["status"] == "Unknown"


def test_node_row_legacy_kubernetes_io_role_label() -> None:
    """Older clusters using ``kubernetes.io/role`` map into the roles list."""
    node = V1Node(
        metadata=V1ObjectMeta(
            name="legacy-cp",
            labels={"kubernetes.io/role": "master"},
        ),
        status=V1NodeStatus(
            conditions=[V1NodeCondition(type="Ready", status="True")],
            node_info=V1NodeSystemInfo(
                architecture="amd64",
                boot_id="b",
                container_runtime_version="docker://20",
                kernel_version="4.19",
                kube_proxy_version="v1.20.0",
                kubelet_version="v1.20.0",
                machine_id="m",
                operating_system="Linux",
                os_image="ubuntu",
                system_uuid="u",
            ),
            addresses=[V1NodeAddress(address="192.168.1.1", type="InternalIP")],
        ),
        spec=V1NodeSpec(taints=[]),
    )
    assert node_row(node)["roles"] == ["master"]


def test_node_row_taints_flattened() -> None:
    """``spec.taints`` flows through ``taint_row`` per taint."""
    taints = [
        V1Taint(key="dedicated", value="gpu", effect="NoSchedule"),
        V1Taint(key="node-role.kubernetes.io/control-plane", value="", effect="NoSchedule"),
    ]
    node = _make_node(name="cp-01", taints=taints)
    rows = node_row(node)["taints"]
    assert len(rows) == 2
    assert rows[0]["key"] == "dedicated"
    assert rows[1]["effect"] == "NoSchedule"


def test_node_row_internal_ip_picked_from_addresses() -> None:
    """Only ``InternalIP`` addresses populate the ``internal_ip`` field."""
    node = V1Node(
        metadata=V1ObjectMeta(name="multi-addr"),
        status=V1NodeStatus(
            conditions=[V1NodeCondition(type="Ready", status="True")],
            node_info=V1NodeSystemInfo(
                architecture="amd64",
                boot_id="b",
                container_runtime_version="containerd://1.7",
                kernel_version="6.1",
                kube_proxy_version="v1.28",
                kubelet_version="v1.28",
                machine_id="m",
                operating_system="Linux",
                os_image="rke2",
                system_uuid="u",
            ),
            addresses=[
                V1NodeAddress(address="1.2.3.4", type="ExternalIP"),
                V1NodeAddress(address="10.0.0.5", type="InternalIP"),
                V1NodeAddress(address="node-1", type="Hostname"),
            ],
        ),
        spec=V1NodeSpec(taints=[]),
    )
    assert node_row(node)["internal_ip"] == "10.0.0.5"


def test_node_row_no_internal_ip_yields_none() -> None:
    """Nodes without an InternalIP address surface ``internal_ip=None``."""
    node = _make_node(name="bare", internal_ip=None)
    assert node_row(node)["internal_ip"] is None


# ---------------------------------------------------------------------------
# Tests -- k8s.namespace.list handler
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_k8s_namespace_list_returns_rows_and_total() -> None:
    """Handler wraps ``list_namespace`` and projects each row through ``namespace_row``."""
    now = datetime(2026, 5, 16, 12, 0, 0, tzinfo=UTC)
    age = timedelta(seconds=8400000)
    namespaces = [
        _make_namespace(name="argocd", phase="Active", created=now - age),
        _make_namespace(name="kube-system", phase="Active", created=now - age),
    ]
    connector = _make_connector()
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1_cls,
    ):
        core_v1_cls.return_value.list_namespace = AsyncMock(
            return_value=V1NamespaceList(items=namespaces, metadata=V1ListMeta())
        )
        result = await connector.k8s_namespace_list(_make_operator(), _TARGET, {})

    assert result["total"] == 2
    assert len(result["rows"]) == 2
    assert {r["name"] for r in result["rows"]} == {"argocd", "kube-system"}
    for row in result["rows"]:
        assert row["status"] == "Active"
        assert isinstance(row["age_seconds"], int)


@pytest.mark.asyncio
async def test_k8s_namespace_list_empty_cluster() -> None:
    """A cluster with no namespaces yields ``rows=[]``, ``total=0``."""
    connector = _make_connector()
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1_cls,
    ):
        core_v1_cls.return_value.list_namespace = AsyncMock(
            return_value=V1NamespaceList(items=[], metadata=V1ListMeta())
        )
        result = await connector.k8s_namespace_list(_make_operator(), _TARGET, {})
    assert result == {"rows": [], "total": 0}


# ---------------------------------------------------------------------------
# Tests -- k8s.node.list handler
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_k8s_node_list_returns_rows_and_total() -> None:
    """Handler projects each node through ``node_row``."""
    nodes = [
        _make_node(name="cp-01", ready="True", roles=["control-plane", "etcd"]),
        _make_node(name="worker-01", ready="True", roles=["worker"]),
    ]
    connector = _make_connector()
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1_cls,
    ):
        core_v1_cls.return_value.list_node = AsyncMock(
            return_value=V1NodeList(items=nodes, metadata=V1ListMeta())
        )
        result = await connector.k8s_node_list(_make_operator(), _TARGET, {})

    assert result["total"] == 2
    names = [row["name"] for row in result["rows"]]
    assert names == ["cp-01", "worker-01"]
    assert result["rows"][0]["roles"] == ["control-plane", "etcd"]
    assert result["rows"][1]["roles"] == ["worker"]


# ---------------------------------------------------------------------------
# Tests -- k8s.ls root view
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_k8s_ls_root_returns_namespaces_and_cluster_kinds() -> None:
    """``k8s.ls /`` returns sorted namespace names + the fixed cluster-kind list."""
    namespaces = [
        _make_namespace(name="zebra"),
        _make_namespace(name="argocd"),
        _make_namespace(name="kube-system"),
    ]
    connector = _make_connector()
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1_cls,
    ):
        core_v1_cls.return_value.list_namespace = AsyncMock(
            return_value=V1NamespaceList(items=namespaces, metadata=V1ListMeta())
        )
        result = await connector.k8s_ls(_make_operator(), _TARGET, {"path": "/"})

    assert result["path"] == "/"
    assert result["namespaces"] == ["argocd", "kube-system", "zebra"]
    assert result["cluster_kinds"] == list(K8S_CLUSTER_KINDS)


@pytest.mark.asyncio
async def test_k8s_ls_default_path_is_root() -> None:
    """Missing ``path`` is equivalent to ``path='/'``."""
    namespaces = [_make_namespace(name="default")]
    connector = _make_connector()
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1_cls,
    ):
        core_v1_cls.return_value.list_namespace = AsyncMock(
            return_value=V1NamespaceList(items=namespaces, metadata=V1ListMeta())
        )
        result = await connector.k8s_ls(_make_operator(), _TARGET, {})  # no path
    assert result["path"] == "/"
    assert result["namespaces"] == ["default"]


# ---------------------------------------------------------------------------
# Tests -- k8s.ls /<namespace> view -- per-kind count
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_k8s_ls_namespace_counts_via_remaining_item_count() -> None:
    """Per-kind count = inline items + ``remaining_item_count`` (avoids full pull)."""
    connector = _make_connector()
    # Build one fake response per kind in K8S_NAMESPACED_KIND_LISTERS so the
    # handler can iterate without raising on a missing attr. The numeric
    # counts differ per kind so the assertions can identify which kind
    # produced which value.
    counts_by_kind = {
        "pods": 7,
        "services": 2,
        "configmaps": 5,
        "events": 100,
        "persistentvolumeclaims": 0,
    }
    # The mocked list responses: limit=1, so ``items`` has 0 or 1 entry and
    # ``remaining_item_count`` carries the rest.
    fake_methods: dict[str, AsyncMock] = {}
    for kind_label, method_name in K8S_NAMESPACED_KIND_LISTERS:
        total = counts_by_kind[kind_label]
        if total == 0:
            inline_items: list[Any] = []
            remaining = 0
        else:
            inline_items = [MagicMock()]
            remaining = total - 1
        resp = MagicMock()
        resp.items = inline_items
        resp.metadata = V1ListMeta(remaining_item_count=remaining)
        fake_methods[method_name] = AsyncMock(return_value=resp)

    core_v1_instance = MagicMock()
    for method_name, mock in fake_methods.items():
        setattr(core_v1_instance, method_name, mock)
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch(
            "meho_backplane.connectors.kubernetes.connector.client.CoreV1Api",
            return_value=core_v1_instance,
        ),
    ):
        result = await connector.k8s_ls(_make_operator(), _TARGET, {"path": "/argocd"})

    assert result["path"] == "/argocd"
    assert result["namespace"] == "argocd"
    assert result["cluster_kinds_omitted"] is True
    kinds_by_label = {entry["kind"]: entry for entry in result["kinds"]}
    for kind_label, expected_total in counts_by_kind.items():
        assert kinds_by_label[kind_label]["count"] == expected_total

    # Every list call was issued with ``limit=1`` and the right namespace.
    for _kind_label, method_name in K8S_NAMESPACED_KIND_LISTERS:
        fake_methods[method_name].assert_awaited_once_with(namespace="argocd", limit=1)


@pytest.mark.asyncio
async def test_k8s_ls_namespace_kind_with_rbac_403_records_error() -> None:
    """A 403 on one kind doesn't poison the whole ``ls`` -- record per-kind error."""
    connector = _make_connector()
    core_v1_instance = MagicMock()
    forbidden = RuntimeError("403 Forbidden")
    for kind_label, method_name in K8S_NAMESPACED_KIND_LISTERS:
        if kind_label == "events":
            setattr(core_v1_instance, method_name, AsyncMock(side_effect=forbidden))
        else:
            resp = MagicMock()
            resp.items = []
            resp.metadata = V1ListMeta(remaining_item_count=0)
            setattr(core_v1_instance, method_name, AsyncMock(return_value=resp))
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch(
            "meho_backplane.connectors.kubernetes.connector.client.CoreV1Api",
            return_value=core_v1_instance,
        ),
    ):
        result = await connector.k8s_ls(_make_operator(), _TARGET, {"path": "/argocd"})

    kinds_by_label = {entry["kind"]: entry for entry in result["kinds"]}
    assert kinds_by_label["events"]["count"] is None
    assert "RuntimeError" in kinds_by_label["events"]["error"]
    # The other kinds still produced zero counts -- the error didn't abort.
    assert kinds_by_label["pods"]["count"] == 0


@pytest.mark.asyncio
async def test_k8s_ls_kind_error_shows_api_message_without_headers() -> None:
    """An API error answer on one kind shows its status and message, not the headers."""
    from kubernetes_asyncio.client.exceptions import ApiException

    header_secret = "made" + "UpCookieValue" + "42"
    answer = MagicMock(
        status=403,
        reason="Forbidden",
        data=b'{"kind": "Status", "message": "events is forbidden", "code": 403}',
    )
    answer.getheaders.return_value = {"Set-Cookie": f"session={header_secret}"}
    forbidden = ApiException(http_resp=answer)
    connector = _make_connector()
    core_v1_instance = MagicMock()
    for kind_label, method_name in K8S_NAMESPACED_KIND_LISTERS:
        if kind_label == "events":
            setattr(core_v1_instance, method_name, AsyncMock(side_effect=forbidden))
        else:
            resp = MagicMock()
            resp.items = []
            resp.metadata = V1ListMeta(remaining_item_count=0)
            setattr(core_v1_instance, method_name, AsyncMock(return_value=resp))
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch(
            "meho_backplane.connectors.kubernetes.connector.client.CoreV1Api",
            return_value=core_v1_instance,
        ),
    ):
        result = await connector.k8s_ls(_make_operator(), _TARGET, {"path": "/argocd"})

    kinds_by_label = {entry["kind"]: entry for entry in result["kinds"]}
    assert kinds_by_label["events"]["count"] is None
    assert kinds_by_label["events"]["error"] == (
        "ApiException: HTTP 403 Forbidden: events is forbidden"
    )
    assert header_secret not in repr(result)


# ---------------------------------------------------------------------------
# Tests -- k8s.ls /<namespace>/<kind> forwarding via execute()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_k8s_ls_namespace_kind_with_no_list_op_raises_and_names_kinds() -> None:
    """A kind with no ``list`` op makes ``k8s.ls`` fail, not answer ``ok`` with rows missing.

    The error names the kinds ``k8s.ls`` can list, so the caller can pick one.
    """
    from meho_backplane.operations import typed_register as tr_module

    connector = _make_connector()
    with patch.object(
        tr_module,
        "encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    ):
        await KubernetesConnector.register_operations()

    with pytest.raises(ValueError, match="cannot list the kind 'widgets'") as excinfo:
        await connector.k8s_ls(_make_operator(), _TARGET, {"path": "/argocd/widgets"})
    for kind in ("cronjobs", "statefulsets", "daemonsets", "pods"):
        assert kind in str(excinfo.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path_kind", "sub_op_id", "sub_params"),
    [
        ("cronjobs", "k8s.cronjob.list", {"namespace": "argocd"}),
        ("statefulsets", "k8s.workload.list", {"namespace": "argocd", "kind": "StatefulSet"}),
        ("daemonsets", "k8s.workload.list", {"namespace": "argocd", "kind": "DaemonSet"}),
        ("statefulset", "k8s.workload.list", {"namespace": "argocd", "kind": "StatefulSet"}),
    ],
)
async def test_k8s_ls_namespace_kind_forwards_to_the_right_list_op(
    path_kind: str, sub_op_id: str, sub_params: dict[str, Any]
) -> None:
    """``cronjobs``, ``statefulsets`` and ``daemonsets`` reach a real list op and return rows."""
    from meho_backplane.connectors.schemas import OperationResult

    connector = _make_connector()
    ok = OperationResult(
        status="ok", op_id=sub_op_id, result={"rows": [{"name": "x"}], "total": 1}, duration_ms=1.0
    )
    operator = _make_operator()
    with patch.object(connector, "execute", AsyncMock(return_value=ok)) as execute:
        result = await connector.k8s_ls(operator, _TARGET, {"path": f"/argocd/{path_kind}"})

    execute.assert_awaited_once_with(_TARGET, sub_op_id, sub_params, operator=operator)
    assert result["forwarded_to"] == sub_op_id
    assert result["result"]["result"]["total"] == 1


@pytest.mark.asyncio
async def test_k8s_ls_namespace_kind_raises_when_the_sub_op_fails() -> None:
    """A sub-op that fails (for example RBAC) is not passed on inside an ``ok`` answer."""
    from meho_backplane.connectors.schemas import OperationResult

    connector = _make_connector()
    failed = OperationResult(
        status="error", op_id="k8s.pod.list", error="connector_error: Forbidden", duration_ms=1.0
    )
    with (
        patch.object(connector, "execute", AsyncMock(return_value=failed)),
        pytest.raises(RuntimeError, match=r"k8s\.pod\.list failed: connector_error: Forbidden"),
    ):
        await connector.k8s_ls(_make_operator(), _TARGET, {"path": "/argocd/pods"})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path_kind", "api_path", "list_method", "items"),
    [
        (
            "cronjobs",
            "meho_backplane.connectors.kubernetes.ops_cronjob_list.client.BatchV1Api",
            "list_namespaced_cron_job",
            V1CronJobList(
                items=[
                    V1CronJob(
                        metadata=V1ObjectMeta(name="backup", namespace="argocd"),
                        spec=V1CronJobSpec(schedule="0 3 * * *", job_template=V1JobTemplateSpec()),
                    )
                ],
                metadata=V1ListMeta(),
            ),
        ),
        (
            "statefulsets",
            "meho_backplane.connectors.kubernetes.ops_workload_set.client.AppsV1Api",
            "list_namespaced_stateful_set",
            V1StatefulSetList(
                items=[
                    V1StatefulSet(
                        metadata=V1ObjectMeta(name="db", namespace="argocd"),
                        spec=V1StatefulSetSpec(
                            replicas=2,
                            selector=V1LabelSelector(match_labels={"app": "db"}),
                            service_name="db",
                            template=V1PodTemplateSpec(),
                        ),
                    )
                ],
                metadata=V1ListMeta(),
            ),
        ),
        (
            "daemonsets",
            "meho_backplane.connectors.kubernetes.ops_workload_set.client.AppsV1Api",
            "list_namespaced_daemon_set",
            V1DaemonSetList(
                items=[
                    V1DaemonSet(
                        metadata=V1ObjectMeta(name="node-agent", namespace="argocd"),
                        spec=V1DaemonSetSpec(
                            selector=V1LabelSelector(match_labels={"app": "agent"}),
                            template=V1PodTemplateSpec(),
                        ),
                    )
                ],
                metadata=V1ListMeta(),
            ),
        ),
    ],
)
async def test_k8s_ls_namespace_kind_forwards_under_the_callers_operator(
    path_kind: str, api_path: str, list_method: str, items: Any
) -> None:
    """The real forwarding path runs the sub-op under the caller's operator and returns rows.

    The credential loader stands in for Vault: it refuses the system operator,
    as Vault refuses its placeholder token. So the rows only come back when
    ``k8s.ls`` hands its own operator to the forwarded call.
    """
    from meho_backplane.connectors._shared.system_operator import is_system_operator
    from meho_backplane.operations import typed_register as tr_module
    from meho_backplane.operations._handler_resolve import reset_handler_cache

    reset_handler_cache()
    with patch.object(
        tr_module,
        "encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    ):
        await KubernetesConnector.register_operations()

    seen_operators: list[Operator] = []

    async def _loader(_target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        if is_system_operator(operator):
            raise RuntimeError("Vault rejects the system operator's placeholder token")
        seen_operators.append(operator)
        return _stub_kubeconfig()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    operator = _make_operator()
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch(api_path) as api_cls,
    ):
        setattr(api_cls.return_value, list_method, AsyncMock(return_value=items))
        result = await connector.k8s_ls(operator, _TARGET, {"path": f"/argocd/{path_kind}"})

    assert seen_operators == [operator]
    assert result["result"]["status"] == "ok"
    assert result["result"]["result"]["total"] == 1
    assert result["result"]["result"]["rows"][0]["namespace"] == "argocd"


def test_k8s_ls_listable_kinds_all_have_a_registered_list_op() -> None:
    """Every kind named in the ``k8s.ls`` error maps to an op that exists."""
    from meho_backplane.connectors.kubernetes import KUBERNETES_OPS
    from meho_backplane.connectors.kubernetes.connector import (
        _APPS_WORKLOAD_KINDS,
        _LS_LISTABLE_KINDS,
        _normalise_kind_to_singular,
    )

    op_ids = {op.op_id for op in KUBERNETES_OPS}
    for kind in _LS_LISTABLE_KINDS:
        singular = _normalise_kind_to_singular(kind)
        expected = (
            "k8s.workload.list" if singular in _APPS_WORKLOAD_KINDS else f"k8s.{singular}.list"
        )
        assert expected in op_ids, kind


@pytest.mark.asyncio
async def test_k8s_ls_path_with_extra_segments_collapses_to_two_arg_forward() -> None:
    """``k8s.ls /ns/kind/extra`` collapses to the ``/ns/kind`` forwarder shape."""
    from meho_backplane.connectors.schemas import OperationResult

    connector = _make_connector()
    ok = OperationResult(
        status="ok", op_id="k8s.service.list", result={"rows": []}, duration_ms=1.0
    )
    with patch.object(connector, "execute", AsyncMock(return_value=ok)):
        result = await connector.k8s_ls(
            _make_operator(), _TARGET, {"path": "/argocd/services/extra/segments"}
        )
    assert result["forwarded_to"] == "k8s.service.list"
    # The path retained is the canonical 2-segment shape.
    assert result["path"] == "/argocd/services"


# ---------------------------------------------------------------------------
# Tests -- _normalise_kind_to_singular (regression: PR #543 review B1)
# ---------------------------------------------------------------------------


def test_normalise_kind_to_singular_pins_every_irregular_plural() -> None:
    """Each entry in ``_PLURAL_TO_SINGULAR_KIND`` maps to its singular form."""
    from meho_backplane.connectors.kubernetes.connector import (
        _PLURAL_TO_SINGULAR_KIND,
        _normalise_kind_to_singular,
    )

    for plural, singular in _PLURAL_TO_SINGULAR_KIND.items():
        assert _normalise_kind_to_singular(plural) == singular


def test_normalise_kind_to_singular_is_idempotent_on_singular_kinds_ending_in_s() -> None:
    """Singular kinds ending in 's' must NOT have the trailing 's' stripped.

    Regression: PR #543 review finding B1. Before the fix, the
    strip-trailing-s default branch mangled ``ingress`` -> ``ingres`` and
    ``storageclass`` -> ``storageclas`` for operators who typed the
    singular form directly (``/argocd/ingress``). The guard now returns
    the kind unchanged when it already matches one of the mapped
    singular forms.
    """
    from meho_backplane.connectors.kubernetes.connector import (
        _PLURAL_TO_SINGULAR_KIND,
        _normalise_kind_to_singular,
    )

    for singular in _PLURAL_TO_SINGULAR_KIND.values():
        assert _normalise_kind_to_singular(singular) == singular, (
            f"singular kind {singular!r} should pass through unchanged"
        )
    # Spot-checks for the most operator-visible cases.
    assert _normalise_kind_to_singular("ingress") == "ingress"
    assert _normalise_kind_to_singular("storageclass") == "storageclass"
    assert _normalise_kind_to_singular("persistentvolume") == "persistentvolume"
    assert _normalise_kind_to_singular("persistentvolumeclaim") == "persistentvolumeclaim"


def test_normalise_kind_to_singular_strips_trailing_s_on_regular_plurals() -> None:
    """The strip-trailing-s default branch still handles the common case."""
    from meho_backplane.connectors.kubernetes.connector import (
        _normalise_kind_to_singular,
    )

    assert _normalise_kind_to_singular("pods") == "pod"
    assert _normalise_kind_to_singular("services") == "service"
    assert _normalise_kind_to_singular("configmaps") == "configmap"
    assert _normalise_kind_to_singular("nodes") == "node"
    assert _normalise_kind_to_singular("namespaces") == "namespace"


@pytest.mark.asyncio
async def test_k8s_ls_forwards_singular_ingress_path_without_mangling() -> None:
    """``/argocd/ingress`` (singular) forwards to ``k8s.ingress.list``, not ``k8s.ingres.list``.

    Regression: PR #543 review finding m2. The forwarder runs the
    operator-typed kind through :func:`_normalise_kind_to_singular`
    before composing the sub-op id; the B1 fix ensures the singular
    form survives the normalisation.
    """
    from meho_backplane.connectors.schemas import OperationResult

    connector = _make_connector()
    ok = OperationResult(
        status="ok", op_id="k8s.ingress.list", result={"rows": []}, duration_ms=1.0
    )
    with patch.object(connector, "execute", AsyncMock(return_value=ok)):
        result = await connector.k8s_ls(_make_operator(), _TARGET, {"path": "/argocd/ingress"})

    assert result["path"] == "/argocd/ingress"
    assert result["forwarded_to"] == "k8s.ingress.list"


# ---------------------------------------------------------------------------
# Tests -- end-to-end through execute() shim (registered op dispatch)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_namespace_list_via_dispatcher_shim_returns_ok() -> None:
    """`k8s.namespace.list` registered -> execute() resolves handler + returns ok."""
    from meho_backplane.operations import typed_register as tr_module
    from meho_backplane.operations._handler_resolve import reset_handler_cache

    reset_handler_cache()
    with patch.object(
        tr_module,
        "encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    ):
        await KubernetesConnector.register_operations()

    connector = _make_connector()
    namespaces = [_make_namespace(name="default"), _make_namespace(name="argocd")]
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1_cls,
    ):
        core_v1_cls.return_value.list_namespace = AsyncMock(
            return_value=V1NamespaceList(items=namespaces, metadata=V1ListMeta())
        )
        result = await connector.execute(_TARGET, "k8s.namespace.list", {})

    assert isinstance(result, OperationResult)
    assert result.status == "ok"
    assert result.op_id == "k8s.namespace.list"
    payload = result.result
    assert isinstance(payload, dict)
    assert payload["total"] == 2


@pytest.mark.asyncio
async def test_node_list_via_dispatcher_shim_returns_ok() -> None:
    """`k8s.node.list` registered -> execute() routes through the shim."""
    from meho_backplane.operations import typed_register as tr_module
    from meho_backplane.operations._handler_resolve import reset_handler_cache

    reset_handler_cache()
    with patch.object(
        tr_module,
        "encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    ):
        await KubernetesConnector.register_operations()

    connector = _make_connector()
    nodes = [_make_node(name="cp-01", roles=["control-plane"])]
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch("meho_backplane.connectors.kubernetes.connector.client.CoreV1Api") as core_v1_cls,
    ):
        core_v1_cls.return_value.list_node = AsyncMock(
            return_value=V1NodeList(items=nodes, metadata=V1ListMeta())
        )
        result = await connector.execute(_TARGET, "k8s.node.list", {})

    assert result.status == "ok"
    assert result.op_id == "k8s.node.list"
    payload = result.result
    assert isinstance(payload, dict)
    assert payload["rows"][0]["name"] == "cp-01"


@pytest.mark.asyncio
async def test_ls_via_dispatcher_shim_rejects_extra_params() -> None:
    """``k8s.ls`` declares ``additionalProperties=False``; junk params are rejected."""
    from meho_backplane.operations import typed_register as tr_module

    with patch.object(
        tr_module,
        "encode_endpoint_text",
        AsyncMock(return_value=[0.1] * 384),
    ):
        await KubernetesConnector.register_operations()

    connector = _make_connector()
    result = await connector.execute(_TARGET, "k8s.ls", {"path": "/", "junk": True})
    assert result.status == "error"
    assert result.error is not None and result.error.startswith("invalid_params:")


async def _ls_namespace_with(events_answer: Any) -> dict[str, Any]:
    """Run ``k8s.ls /argocd``; events answer *events_answer*, the rest is empty."""
    core_v1_instance = MagicMock()
    for kind_label, method_name in K8S_NAMESPACED_KIND_LISTERS:
        if kind_label == "events":
            mock = (
                AsyncMock(side_effect=events_answer)
                if isinstance(events_answer, Exception)
                else AsyncMock(return_value=events_answer)
            )
        else:
            empty = MagicMock()
            empty.items = []
            empty.metadata = V1ListMeta(remaining_item_count=0)
            mock = AsyncMock(return_value=empty)
        setattr(core_v1_instance, method_name, mock)
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch(
            "meho_backplane.connectors.kubernetes.connector.client.CoreV1Api",
            return_value=core_v1_instance,
        ),
    ):
        result = await _make_connector().k8s_ls(_make_operator(), _TARGET, {"path": "/argocd"})
    return {entry["kind"]: entry for entry in result["kinds"]}


@pytest.mark.asyncio
async def test_k8s_ls_count_is_unknown_when_the_server_leaves_out_the_rest() -> None:
    """More rows (a continue token) but no remaining_item_count: not a count of 1."""
    resp = MagicMock()
    resp.items = [MagicMock()]
    resp.metadata = V1ListMeta(_continue="next-page")
    kinds = await _ls_namespace_with(resp)
    assert kinds["events"]["count"] is None
    assert kinds["events"]["error"] == "the API server did not say how many there are"
    assert kinds["pods"]["count"] == 0


@pytest.mark.asyncio
async def test_k8s_ls_count_without_more_rows_is_the_rows_read() -> None:
    """No continue token and no remaining_item_count: the one page is the whole list."""
    resp = MagicMock()
    resp.items = [MagicMock()]
    resp.metadata = V1ListMeta()
    kinds = await _ls_namespace_with(resp)
    assert kinds["events"]["count"] == 1
    assert "error" not in kinds["events"]


@pytest.mark.asyncio
async def test_k8s_ls_kind_error_names_only_the_class_of_a_non_api_error() -> None:
    """The text of another exception can hold a URL or a token; it is left out."""
    made_up_secret = "made-up-ls-token-8812"
    kinds = await _ls_namespace_with(OSError(f"dial https://u:{made_up_secret}@api"))
    assert kinds["events"]["count"] is None
    assert kinds["events"]["error"] == "OSError"
    assert made_up_secret not in repr(kinds)


@pytest.mark.asyncio
@pytest.mark.parametrize("remaining", [-1, True])
async def test_k8s_ls_count_is_unknown_for_an_odd_remaining_count(remaining: Any) -> None:
    """A negative or true/false remaining_item_count is not a count."""
    resp = MagicMock()
    resp.items = [MagicMock()]
    resp.metadata = MagicMock(remaining_item_count=remaining, _continue=None)
    kinds = await _ls_namespace_with(resp)
    assert kinds["events"]["count"] is None
    assert "error" in kinds["events"]
