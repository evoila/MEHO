# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``deploy/values-examples/values-vks.yaml`` is the file a VKS install starts from (#5833).

A VKS cluster brings no ingress controller, so the file names Traefik, and its
network layer (Antrea) enforces network rules. The network rules of the
built-in OpenBao and Keycloak are off by default; the file turns them on, and
lets Traefik into Keycloak so logins work. It also turns on the web console
(off by default) and keeps Traefik on HTTPS only: the lab Traefik served MEHO
and the Keycloak login on plain HTTP too. This test keeps the file valid and
those settings on.

Skips where ``helm`` is absent unless ``MEHO_REQUIRE_HELM=1``.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.test_chart_image_registry import _CHART_DIR

_VALUES_VKS = _CHART_DIR.parents[1] / "values-examples" / "values-vks.yaml"
_VKS_PAGE = _CHART_DIR.parents[2] / "docs-site" / "install" / "form-3-vks.md"
_FROM_TRAEFIK = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "traefik"}}}

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None and os.environ.get("MEHO_REQUIRE_HELM") != "1",
    reason="helm not installed; set MEHO_REQUIRE_HELM=1 to fail instead of skip",
)


@pytest.mark.parametrize("release", ["meho", "meho-two"])
def test_values_vks_renders_the_built_in_core_behind_traefik(release: str) -> None:
    """The file works for any release name, also a second MEHO in one cluster (#7613).

    Another release sets the web console's Secret in its own values file, as
    form-3-vks.md says: values-vks.yaml names `meho-core-ui-auth`, because
    chart 0.45.0 refuses an empty name.
    """
    own_values = (
        [] if release == "meho" else ["--set", f"uiConsole.secretName={release}-core-ui-auth"]
    )
    result = subprocess.run(
        [
            "helm",
            "template",
            release,
            str(_CHART_DIR),
            "-f",
            str(_VALUES_VKS),
            "--set",
            "image.tag=test",
            "--set",
            "ingress.host=meho.test",
            "--set",
            "coreKeycloak.hostname=meho.test",
            "--set",
            "coreKeycloak.firstTenantId=00000000-0000-0000-0000-000000000001",
            *own_values,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    docs = {
        f"{doc['kind']}/{doc['metadata']['name']}": doc
        for doc in yaml.safe_load_all(result.stdout)
        if doc
    }
    core = {
        f"StatefulSet/{release}-postgres",
        f"StatefulSet/{release}-keycloak",
        f"StatefulSet/{release}-vault",
    }
    assert core <= set(docs)
    assert docs[f"Ingress/{release}"]["spec"]["ingressClassName"] == "traefik"
    assert _FROM_TRAEFIK in docs[f"NetworkPolicy/{release}"]["spec"]["ingress"][0]["from"]
    assert f"NetworkPolicy/{release}-keycloak" in docs
    login_policy = docs[f"NetworkPolicy/{release}-keycloak-ingress"]
    assert login_policy["spec"]["ingress"][0]["from"] == [_FROM_TRAEFIK]
    vault_policy = docs[f"NetworkPolicy/{release}-vault"]
    assert _FROM_TRAEFIK not in vault_policy["spec"]["ingress"][0]["from"]
    annotations = docs[f"Ingress/{release}"]["metadata"]["annotations"]
    assert annotations["traefik.ingress.kubernetes.io/router.entrypoints"] == "websecure"
    env = {
        e["name"]: e
        for e in docs[f"Deployment/{release}"]["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    for name in ("UI_KEYCLOAK_CLIENT_SECRET", "UI_SESSION_ENCRYPTION_KEY"):
        assert env[name]["valueFrom"]["secretKeyRef"]["name"] == f"{release}-core-ui-auth"


def _own_values_from_page(*, with_registry: bool) -> str:
    """The `values.yaml` of Step 3.2, built word for word from form-3-vks.md.

    It is the first YAML block after "Then write `values.yaml`:", plus the
    `config:` block the page adds to it. Without a registry, the reader
    leaves out the comment and the four lines from `global:` on, as the
    comment in the block says.
    """
    page = _VKS_PAGE.read_text(encoding="utf-8")
    blocks = re.findall(
        r"^```yaml\n(.*?)^```", page.split("Then write `values.yaml`:", 1)[1], re.M | re.S
    )
    own, config = blocks[0], blocks[1]
    assert config.startswith("config:"), config
    if not with_registry:
        lines = own.splitlines(keepends=True)
        start = next(
            i for i, line in enumerate(lines) if line.startswith("# Only with no internet")
        )
        assert lines[start + 2] == "global:\n", lines[start : start + 3]
        own = "".join(lines[:start] + lines[start + 6 :])
    own = own.replace('"<the UUID from uuidgen>"', '"00000000-0000-0000-0000-000000000001"')
    return own + config


@pytest.mark.parametrize("with_registry", [True, False])
def test_vks_page_values_keep_the_traefik_rule_and_extra_egress(
    with_registry: bool, tmp_path: Path
) -> None:
    """Both value files of the VKS page together keep every network rule.

    `values-vks.yaml` and the reader's `values.yaml` both have a `networkPolicy:`
    key. Helm merges the two files, so the rule for Traefik and the reader's
    `extraEgress` rule must both stay. A cluster with internet leaves out the
    registry lines; an empty `global:` left behind would stop the install.
    """
    own = tmp_path / "values.yaml"
    own.write_text(_own_values_from_page(with_registry=with_registry), encoding="utf-8")
    result = subprocess.run(
        ["helm", "template", "meho", str(_CHART_DIR), "-f", str(_VALUES_VKS), "-f", str(own)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    docs = {
        f"{doc['kind']}/{doc['metadata']['name']}": doc
        for doc in yaml.safe_load_all(result.stdout)
        if doc
    }
    assert [rule["host"] for rule in docs["Ingress/meho"]["spec"]["rules"]] == ["meho.example.com"]
    policy = docs["NetworkPolicy/meho"]["spec"]
    assert _FROM_TRAEFIK in policy["ingress"][0]["from"]
    egress_blocks = [
        to["ipBlock"] for rule in policy["egress"] for to in rule["to"] if "ipBlock" in to
    ]
    assert {"cidr": "192.0.2.10/32"} in egress_blocks
    image = docs["Deployment/meho"]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert image.startswith("registry.example.com/meho/") is with_registry
