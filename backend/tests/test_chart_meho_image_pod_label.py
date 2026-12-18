# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every pod that runs the MEHO image carries the label the Tetragon policy
of ``deploy/k8s-policies/tetragon/`` selects, and no other pod does.

The core's setup Jobs and the update Job leave out ``meho.selectorLabels``
(the backplane's NetworkPolicy selects by those and allows no Kubernetes
API), so they have no ``app.kubernetes.io/name`` label. The policy once
selected by that label and so watched none of them. Now it selects
``app.kubernetes.io/part-of``, which ``meho.imagePodLabels`` writes.

The renders cover every MEHO-image pod: the built-in core (form 2's
values), bring-your-own PostgreSQL (the migration Job), and the update Job,
which needs a live Deployment, so its render uses a copy of the chart whose
``lookup`` returns one. The test skips where ``helm`` is absent; CI sets
``MEHO_REQUIRE_HELM=1`` so there it fails.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CHART_DIR = _REPO_ROOT / "deploy" / "charts" / "meho"
_SINGLE_NODE = _REPO_ROOT / "deploy" / "linux-server" / "values-single-node.yaml"
_TETRAGON = _REPO_ROOT / "deploy" / "k8s-policies" / "tetragon" / "meho-tracing-policy.yaml"
_IMAGE = "ghcr.io/evoila/meho"
_LABEL = "app.kubernetes.io/part-of"
_LOOKUP_LINE = (
    '{{- $live := lookup "apps/v1" "Deployment" .Release.Namespace (include "meho.fullname" .) }}'
)
_LIVE_ROLLING = (
    '{{- $live := dict "spec" (dict "strategy" (dict "type" "RollingUpdate"'
    ' "rollingUpdate" (dict "maxSurge" "25%" "maxUnavailable" "25%"))) }}'
)

_CORE = [
    "-f",
    str(_SINGLE_NODE),
    "--set",
    "ingress.host=meho.example.com",
    "--set",
    "coreKeycloak.hostname=meho.example.com",
    "--set",
    "coreKeycloak.firstTenantId=00000000-0000-4000-8000-000000000001",
    "--set",
    "coreKeycloak.firstLogin.adminUsername=admin",
]
_OWN_POSTGRES = [
    "--set",
    "corePostgres.enabled=false",
    "--set",
    "coreKeycloak.enabled=false",
    "--set",
    "coreVault.enabled=false",
    "--set",
    "ingress.host=meho.test",
    "--set",
    "ingress.tls.secretName=meho-tls",
    "--set",
    "postgres.credentialsSecret=meho-postgres",
    "--set",
    "vault.address=https://vault.test",
    "--set",
    "config.vaultAddr=https://vault.test",
    "--set",
    "keycloak.issuer=https://keycloak.test/realms/meho",
    "--set",
    "config.keycloakIssuerUrl=https://keycloak.test/realms/meho",
    "--set",
    "config.keycloakAudience=meho-backplane",
    "--set",
    "networkPolicy.enabled=false",
]

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None and os.environ.get("MEHO_REQUIRE_HELM") != "1",
    reason="helm not installed; set MEHO_REQUIRE_HELM=1 to fail instead of skip",
)


def _render(chart: Path, *args: str) -> list[dict[str, Any]]:
    result = subprocess.run(
        [
            "helm",
            "template",
            "meho",
            str(chart),
            "--namespace",
            "meho",
            "--set",
            "image.tag=test",
            *args,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    return [d for d in yaml.safe_load_all(result.stdout) if d]


def _chart_with_live_deployment(tmp_path: Path) -> Path:
    chart = tmp_path / "meho"
    shutil.copytree(_CHART_DIR, chart)
    template = chart / "templates" / "update-strategy-job.yaml"
    text = template.read_text()
    assert text.count(_LOOKUP_LINE) == 1, "the lookup line changed; update this test"
    template.write_text(text.replace(_LOOKUP_LINE, _LIVE_ROLLING))
    return chart


def _pods(docs: list[dict[str, Any]]) -> dict[str, tuple[bool, dict[str, str]]]:
    """Each pod template by '<kind>/<name>': does it run the MEHO image, and
    its labels."""
    pods = {}
    for doc in docs:
        template = doc if doc["kind"] == "Pod" else (doc.get("spec") or {}).get("template")
        if not template:
            continue
        spec = template["spec"]
        images = [c["image"] for c in spec.get("containers", []) + spec.get("initContainers", [])]
        runs_meho = any(image.startswith(f"{_IMAGE}:") for image in images)
        pods[f"{doc['kind']}/{doc['metadata']['name']}"] = (
            runs_meho,
            template["metadata"].get("labels") or {},
        )
    return pods


def _selected_value() -> str:
    (value,) = yaml.safe_load(_TETRAGON.read_text())["spec"]["podSelector"]["matchLabels"].values()
    return str(value)


def _assert_only_meho_image_pods_carry_the_label(
    pods: dict[str, tuple[bool, dict[str, str]]],
) -> None:
    for name, (runs_meho, labels) in pods.items():
        if runs_meho:
            assert labels.get(_LABEL) == _selected_value(), name
        else:
            assert _LABEL not in labels, name


def test_the_core_jobs_and_the_backplane_carry_the_label() -> None:
    pods = _pods(_render(_CHART_DIR, *_CORE))

    meho_pods = {name for name, (runs_meho, _) in pods.items() if runs_meho}
    assert meho_pods == {
        "Deployment/meho",
        "Job/meho-core-bootstrap",
        "Job/meho-core-ca-publish",
        "Job/meho-core-secrets",
        "Job/meho-check-manage-realm",
    } | {name for name in meho_pods if name.startswith("Job/meho-vault-init-")}
    assert any(name.startswith("Job/meho-vault-init-") for name in meho_pods)
    _assert_only_meho_image_pods_carry_the_label(pods)
    # The setup Jobs still leave out the name label: the backplane's
    # NetworkPolicy must not select them.
    assert "app.kubernetes.io/name" not in pods["Job/meho-core-secrets"][1]


def test_the_migration_job_carries_the_label() -> None:
    pods = _pods(_render(_CHART_DIR, *_OWN_POSTGRES))

    assert pods["Job/meho-migrate"][0]
    _assert_only_meho_image_pods_carry_the_label(pods)


def test_the_update_job_carries_the_label(tmp_path: Path) -> None:
    pods = _pods(_render(_chart_with_live_deployment(tmp_path), *_OWN_POSTGRES))

    assert pods["Job/meho-update-strategy"][0]
    assert "app.kubernetes.io/name" not in pods["Job/meho-update-strategy"][1]
    _assert_only_meho_image_pods_carry_the_label(pods)


def test_name_override_changes_the_label_with_it() -> None:
    # The policy file names the default; README tells a customer with
    # nameOverride to change it. The label follows the override.
    pods = _pods(_render(_CHART_DIR, *_OWN_POSTGRES, "--set", "nameOverride=other"))

    assert pods["Job/meho-other-migrate"][1][_LABEL] == "other"
