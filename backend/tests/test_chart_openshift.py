# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""OpenShift picks the user ids of every pod (#4102).

OpenShift's default security rule (``restricted-v2``) gives each project its
own range of user ids and refuses a pod that asks for a fixed one outside
it. With ``global.openshift: true`` every pod of the chart and its subcharts
leaves out ``runAsUser``, ``runAsGroup`` and ``fsGroup``; the rest of the
security context stays. A pod the switch misses fails only on an OpenShift
install, so these tests check every pod: with every part on (the render and
the pod list come from ``test_chart_image_registry.py``), and in a
bring-your-own render, which adds the migration Job.

``deploy/values-examples/values-openshift.yaml`` is the file an OpenShift
install starts from; the tests at the end keep it valid.

In a data center OpenShift's router runs on the host network, so its traffic
does not come from the ``openshift-ingress`` namespace. With
``global.openshift: true`` the backplane's network rule lets the router in by
the label OpenShift sets for it (``policy-group.network.openshift.io/ingress``),
and the values file turns every network rule on (#4050). Its DNS rule allows
OpenShift's DNS pods, which answer on port 5353, not 53.

Skips where ``helm`` is absent unless ``MEHO_REQUIRE_HELM=1``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any

import pytest
import yaml

from tests.test_chart_image_registry import (
    _ALL_ON,
    _CHART_DIR,
    _EXPECTED_PODS,
    _helm_template,
    _pods,
)

_IDS = {"runAsUser", "runAsGroup", "fsGroup"}
_OPENSHIFT = ["--set", "global.openshift=true"]
_VALUES_OPENSHIFT = _CHART_DIR.parents[1] / "values-examples" / "values-openshift.yaml"
_FROM_ROUTER = {
    "namespaceSelector": {"matchLabels": {"policy-group.network.openshift.io/ingress": ""}}
}
_OPENSHIFT_DNS = {
    "to": [
        {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "openshift-dns"}},
            "podSelector": {"matchLabels": {"dns.operator.openshift.io/daemonset-dns": "default"}},
        }
    ],
    "ports": [{"port": 5353, "protocol": "UDP"}, {"port": 5353, "protocol": "TCP"}],
}
_COREDNS = {
    "to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
    "ports": [{"port": 53, "protocol": "UDP"}],
}

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None and os.environ.get("MEHO_REQUIRE_HELM") != "1",
    reason="helm not installed; set MEHO_REQUIRE_HELM=1 to fail instead of skip",
)


def _assert_no_fixed_ids(key: str, spec: dict[str, Any]) -> None:
    assert not _IDS & set(spec.get("securityContext", {})), key
    for container in spec.get("initContainers", []) + spec["containers"]:
        assert not _IDS & set(container.get("securityContext", {})), f"{key}/{container['name']}"


def test_openshift_leaves_out_the_user_ids_in_every_pod() -> None:
    all_on = _pods(*_ALL_ON, *_OPENSHIFT)
    assert set(all_on) == _EXPECTED_PODS
    bring_your_own = _pods(*_OPENSHIFT)
    assert "Job/test-meho-migrate" in bring_your_own
    for key, spec in {**all_on, **bring_your_own}.items():
        _assert_no_fixed_ids(key, spec)


def test_other_clusters_keep_the_fixed_user_ids() -> None:
    pods = _pods(*_ALL_ON)
    for key in ("Deployment/test-meho", "Job/test-core-secrets", "Job/test-core-bootstrap"):
        assert pods[key]["securityContext"]["runAsUser"] == 1001, key
    for key in ("Deployment/test-broadcast", "Deployment/test-result-cache"):
        assert pods[key]["securityContext"]["runAsUser"] == 999, key
        assert pods[key]["securityContext"]["fsGroup"] == 999, key


def _render_values_openshift() -> dict[str, dict[str, Any]]:
    """Render the chart with ``values-openshift.yaml``, keyed by ``Kind/name``."""
    result = subprocess.run(
        [
            "helm",
            "template",
            "meho",
            str(_CHART_DIR),
            "-f",
            str(_VALUES_OPENSHIFT),
            "--set",
            "image.tag=test",
            "--set",
            "ingress.host=meho.test",
            "--set",
            "coreKeycloak.hostname=meho.test",
            "--set",
            "coreKeycloak.firstTenantId=00000000-0000-0000-0000-000000000001",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return {
        f"{doc['kind']}/{doc['metadata']['name']}": doc
        for doc in yaml.safe_load_all(result.stdout)
        if doc
    }


def _network_policy(docs: dict[str, dict[str, Any]], name: str) -> dict[str, Any]:
    assert f"NetworkPolicy/{name}" in docs, sorted(k for k in docs if k.startswith("Network"))
    return docs[f"NetworkPolicy/{name}"]["spec"]


def test_values_openshift_renders_the_built_in_core() -> None:
    docs = _render_values_openshift()
    core = {"StatefulSet/meho-postgres", "StatefulSet/meho-keycloak", "StatefulSet/meho-vault"}
    assert core <= set(docs)
    assert docs["Ingress/meho"]["spec"]["ingressClassName"] == "openshift-default"
    for key, doc in docs.items():
        if doc["kind"] in {"Deployment", "StatefulSet", "Job"}:
            _assert_no_fixed_ids(key, doc["spec"]["template"]["spec"])


def test_values_openshift_turns_every_network_rule_on_and_lets_the_router_in() -> None:
    docs = _render_values_openshift()
    backplane = _network_policy(docs, "meho")
    assert backplane["ingress"][0]["from"] == [_FROM_ROUTER]
    assert backplane["ingress"][0]["ports"] == [{"port": 8000, "protocol": "TCP"}]
    # OpenShift's DNS pods answer on 5353: with the CoreDNS rule MEHO could
    # not look up its own database and the install stopped (found on a
    # real OpenShift 4.22 cluster).
    assert _OPENSHIFT_DNS in backplane["egress"]
    assert _COREDNS not in backplane["egress"]
    keycloak = _network_policy(docs, "meho-keycloak")
    assert _FROM_ROUTER in keycloak["ingress"][0]["from"]
    vault = _network_policy(docs, "meho-vault")
    assert _FROM_ROUTER not in vault["ingress"][0]["from"]
    for name in ("meho-postgres", "meho-broadcast"):
        _network_policy(docs, name)


def test_openshift_ignores_the_ingress_controller_namespace() -> None:
    """A namespace name left in a values file must not open the backplane on OpenShift."""
    result = _helm_template(
        *_OPENSHIFT, "--set", "networkPolicy.ingressControllerNamespace=openshift-ingress"
    )
    assert result.returncode == 0, result.stderr
    policy = next(
        doc
        for doc in yaml.safe_load_all(result.stdout)
        if doc and doc["kind"] == "NetworkPolicy" and doc["metadata"]["name"] == "test-meho"
    )
    assert policy["spec"]["ingress"][0]["from"] == [_FROM_ROUTER]


@pytest.mark.parametrize(
    ("extra", "namespace"),
    [
        ([], "ingress-nginx"),
        (["--set", "global.openshift=false"], "ingress-nginx"),
        (["--set", "networkPolicy.ingressControllerNamespace=traefik"], "traefik"),
    ],
)
def test_other_clusters_keep_the_namespace_rule(extra: list[str], namespace: str) -> None:
    result = _helm_template(*extra)
    assert result.returncode == 0, result.stderr
    policy = next(
        doc
        for doc in yaml.safe_load_all(result.stdout)
        if doc and doc["kind"] == "NetworkPolicy" and doc["metadata"]["name"] == "test-meho"
    )
    assert policy["spec"]["ingress"][0] == {
        "from": [
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}}}
        ],
        "ports": [{"port": 8000, "protocol": "TCP"}],
    }
    assert _COREDNS in policy["spec"]["egress"]
    assert _OPENSHIFT_DNS not in policy["spec"]["egress"]
