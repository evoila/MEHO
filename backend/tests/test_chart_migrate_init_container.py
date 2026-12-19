# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Where the chart runs the database migration, in each mode (#5233).

* **Bring your own PostgreSQL** (``corePostgres.enabled: false``): the
  ``pre-install,pre-upgrade`` hook Job ``<release>-meho-migrate``. The
  database exists before ``helm install``. The render of this mode must not
  change (``test_chart_bring_your_own_render.py``).
* **Built-in PostgreSQL** (``corePostgres.enabled: true``): Helm runs
  hooks before it creates the database, so the Job is not rendered. The
  backplane Deployment gets the init container ``migrate`` instead, which
  runs the same runner before the backplane starts.

The init container must stay the same container as the Job: image (with
the digest pin), command, environment, security context, volumes and
resources. These tests compare the two renders, so a change to one that
misses the other fails here.

Skips where ``helm`` is absent unless ``MEHO_REQUIRE_HELM=1``.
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
_FORM_2_VALUES = [
    _REPO_ROOT / "deploy" / "linux-server" / "packaging" / "render-values.yaml",
    _REPO_ROOT / "deploy" / "linux-server" / "values-single-node.yaml",
]

_BASE_OVERRIDES = [
    # Bring-your-own unless a test turns a built-in part on (#4047).
    "--set",
    "corePostgres.enabled=false",
    "--set",
    "coreKeycloak.enabled=false",
    "--set",
    "coreVault.enabled=false",
    "--set",
    "image.tag=test",
    "--set",
    "ingress.host=meho.test",
    "--set",
    "ingress.tls.secretName=meho-tls",
    "--set",
    "postgres.credentialsSecret=test-core-postgres-meho",
    "--set",
    "vault.address=https://vault.test",
    "--set",
    "keycloak.issuer=https://keycloak.test/realms/meho",
    "--set",
    "config.keycloakIssuerUrl=https://keycloak.test/realms/meho",
    "--set",
    "config.keycloakAudience=meho-backplane",
    "--set",
    "config.vaultAddr=https://vault.test",
    "--set",
    "networkPolicy.postgresCIDR=10.0.1.0/24",
    "--set",
    "networkPolicy.vaultCIDR=10.0.2.0/24",
    "--set",
    "networkPolicy.keycloakCIDR=10.0.3.0/24",
]

# Operator extras the Job and the init container must both carry. The
# runtime login is what the built-in PostgreSQL sets up on its own; the
# bring-your-own render names the same role and Secret so the two renders
# compare line by line.
_EXTRAS = [
    "--set",
    "postgres.runtime.role=meho_app",
    "--set",
    "postgres.runtime.credentialsSecret=test-core-postgres-meho-app",
    "--set",
    "image.digest=sha256:" + "a" * 64,
    "--set",
    "global.imageRegistry=registry.example.test/mirror",
    "--set-json",
    'extraEnv=[{"name":"SSL_CERT_FILE","value":"/etc/ssl/bundle/ca.crt"}]',
    "--set-json",
    'extraVolumeMounts=[{"name":"trust","mountPath":"/etc/ssl/bundle","readOnly":true}]',
    "--set-json",
    'extraVolumes=[{"name":"trust","configMap":{"name":"trust-bundle"}}]',
]

_CORE_ON = ["--set", "corePostgres.enabled=true", "--set", "postgres.credentialsSecret="]

# Everything that makes the runner's container; `name` is "migrate" in both.
_SAME_FIELDS = (
    "name",
    "image",
    "imagePullPolicy",
    "command",
    "env",
    "resources",
    "securityContext",
    "volumeMounts",
)

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None and os.environ.get("MEHO_REQUIRE_HELM") != "1",
    reason="helm not installed; set MEHO_REQUIRE_HELM=1 to fail instead of skip",
)


def _render(
    *extra: str, base: list[str] | None = None, release: str = "test"
) -> list[dict[str, Any]]:
    overrides = _BASE_OVERRIDES if base is None else base
    result = subprocess.run(
        ["helm", "template", release, str(_CHART_DIR), *overrides, *extra],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def _migrate_jobs(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        d for d in docs if d["kind"] == "Job" and d["metadata"]["name"].endswith("-meho-migrate")
    ]


def _backplane_pod(docs: list[dict[str, Any]]) -> dict[str, Any]:
    (deployment,) = [
        d
        for d in docs
        if d["kind"] == "Deployment" and d["metadata"]["labels"]["app.kubernetes.io/name"] == "meho"
    ]
    spec: dict[str, Any] = deployment["spec"]["template"]["spec"]
    return spec


def test_bring_your_own_keeps_the_hook_job_and_no_init_container() -> None:
    docs = _render()

    (job,) = _migrate_jobs(docs)
    assert job["metadata"]["annotations"]["helm.sh/hook"] == "pre-install,pre-upgrade"
    assert "initContainers" not in _backplane_pod(docs)


def test_built_in_postgres_migrates_in_the_backplane_pod() -> None:
    docs = _render(*_CORE_ON)

    assert _migrate_jobs(docs) == []
    pod = _backplane_pod(docs)
    (init,) = pod["initContainers"]
    assert init["name"] == "migrate"
    assert init["command"] == ["python", "-m", "meho_backplane.db.migrate"]
    # The runner needs the owner login, the name of the runtime role it
    # grants (test_chart_runtime_database_login.py) and the key of the
    # keyed values a step writes (the PARAMS_HASH_KEY tests at the end of this file).
    assert [e["name"] for e in init["env"]] == [
        "DATABASE_URL",
        "DATABASE_RUNTIME_ROLE",
        "PARAMS_HASH_KEY",
    ]
    assert init["env"][0]["valueFrom"]["secretKeyRef"] == {
        "name": "test-core-postgres-meho",
        "key": "url",
    }
    assert init["env"][1]["value"] == "meho_app"
    # The /tmp emptyDir is the pod's own volume.
    assert {"name": "tmp", "mountPath": "/tmp"} in init["volumeMounts"]
    assert {"name": "tmp", "emptyDir": {}} in pod["volumes"]


def test_built_in_postgres_runs_no_pre_install_job_that_needs_the_database() -> None:
    """Only the secrets Job runs before the release objects exist.

    A pre-install hook that needs the database waits for a database Helm
    has not created yet; that was the bug of #5233.
    """
    docs = _render(*_CORE_ON)

    pre_install_jobs = [
        d["metadata"]["name"]
        for d in docs
        if d["kind"] == "Job"
        and "pre-install" in d["metadata"].get("annotations", {}).get("helm.sh/hook", "")
    ]
    assert pre_install_jobs == ["test-core-secrets"]


def test_init_container_is_the_same_container_as_the_hook_job() -> None:
    # The built-in part makes the key Secret; the Job names the same one.
    (job,) = _migrate_jobs(
        _render(*_EXTRAS, "--set", "paramsHashKey.secretName=test-core-params-hash")
    )
    job_pod = job["spec"]["template"]["spec"]
    job_container = job_pod["containers"][0]
    pod = _backplane_pod(_render(*_EXTRAS, *_CORE_ON))
    (init,) = pod["initContainers"]

    for field in _SAME_FIELDS:
        assert init.get(field) == job_container.get(field), field
    # The Job reads the hook ConfigMap, the pod the release object;
    # test_the_migration_job_reads_the_hook_configmap checks that both
    # hold the same data.
    assert job_container["envFrom"] == [{"configMapRef": {"name": "test-meho-config"}}]
    assert init["envFrom"] == [{"configMapRef": {"name": "test-meho-settings"}}]
    assert init["image"] == "registry.example.test/mirror/evoila/meho@sha256:" + "a" * 64
    assert init["image"] == pod["containers"][0]["image"]
    assert {"name": "SSL_CERT_FILE", "value": "/etc/ssl/bundle/ca.crt"} in init["env"]
    assert {"name": "trust", "configMap": {"name": "trust-bundle"}} in pod["volumes"]
    # Same pod-level security context as the Job: runAsNonRoot and the
    # RuntimeDefault seccomp profile hold for the init container too.
    assert pod["securityContext"] == job_pod["securityContext"]


def test_init_container_meets_the_restricted_pod_security_standard() -> None:
    pod = _backplane_pod(_render(*_CORE_ON))
    (init,) = pod["initContainers"]

    assert pod["securityContext"]["runAsNonRoot"] is True
    assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    assert init["securityContext"]["allowPrivilegeEscalation"] is False
    assert init["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert init["securityContext"]["readOnlyRootFilesystem"] is True
    assert "privileged" not in init["securityContext"]


def test_form_2_render_migrates_in_the_backplane_pod() -> None:
    """The form-2 download values (built-in parts on) get the init container.

    ``install_core`` (``deploy/linux-server/lib/core.sh``) runs one
    ``helm upgrade --install --wait --wait-for-jobs`` with these values,
    release ``meho`` in namespace ``meho``.
    """
    files = [arg for path in _FORM_2_VALUES for arg in ("-f", str(path))]
    docs = _render(
        *files, "--set", "image.tag=test", "--namespace", "meho", base=[], release="meho"
    )

    assert _migrate_jobs(docs) == []
    (init,) = _backplane_pod(docs)["initContainers"]
    assert init["name"] == "migrate"
    assert init["env"][0]["valueFrom"]["secretKeyRef"]["name"] == "meho-core-postgres-meho"


def _hash_key_ref(container: dict[str, Any]) -> dict[str, Any] | None:
    """The Secret reference of a container's PARAMS_HASH_KEY, or ``None``."""
    for entry in container.get("env", []):
        if entry["name"] == "PARAMS_HASH_KEY":
            ref: dict[str, Any] = entry["valueFrom"]["secretKeyRef"]
            return ref
    return None


def _backplane_container(docs: list[dict[str, Any]]) -> dict[str, Any]:
    (container,) = [c for c in _backplane_pod(docs)["containers"] if c["name"] == "backplane"]
    return container


def test_the_init_container_gets_the_key_of_the_backplane() -> None:
    """A migration step that writes a keyed value uses the key of the pods."""
    docs = _render(*_CORE_ON)
    (init,) = _backplane_pod(docs)["initContainers"]

    key = _hash_key_ref(_backplane_container(docs))

    assert key == {"name": "test-core-params-hash", "key": "params_hash_key"}
    assert _hash_key_ref(init) == key


def test_the_migration_job_gets_the_key_of_the_backplane() -> None:
    docs = _render("--set", "paramsHashKey.secretName=my-params-hash")
    (job,) = _migrate_jobs(docs)

    key = _hash_key_ref(_backplane_container(docs))

    assert key == {"name": "my-params-hash", "key": "params_hash_key"}
    assert _hash_key_ref(job["spec"]["template"]["spec"]["containers"][0]) == key


def test_without_a_key_secret_no_container_gets_the_key() -> None:
    docs = _render()
    (job,) = _migrate_jobs(docs)

    assert _hash_key_ref(_backplane_container(docs)) is None
    assert _hash_key_ref(job["spec"]["template"]["spec"]["containers"][0]) is None


def _config_maps(docs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {d["metadata"]["name"]: d for d in docs if d["kind"] == "ConfigMap"}


def _hook(doc: dict[str, Any]) -> dict[str, str]:
    annotations: dict[str, str] = doc["metadata"].get("annotations") or {}
    return {k: v for k, v in annotations.items() if k.startswith("helm.sh/hook")}


_POSTGRES = pytest.mark.parametrize(
    "core_postgres", [False, True], ids=["own-postgres", "built-in-postgres"]
)


@_POSTGRES
def test_the_pod_reads_a_settings_configmap_that_is_a_normal_release_object(
    core_postgres: bool,
) -> None:
    """Helm changes a release object on every upgrade, also with --no-hooks.

    As a hook, the ConfigMap the pod read was not changed by
    `helm upgrade --no-hooks`, so new settings never reached the pod.
    """
    docs = _render(*_EXTRAS, *(_CORE_ON if core_postgres else []))

    assert _hook(_config_maps(docs)["test-meho-settings"]) == {}
    pod = _backplane_pod(docs)
    for container in [*pod.get("initContainers", []), *pod["containers"]]:
        if "envFrom" in container:
            assert container["envFrom"] == [{"configMapRef": {"name": "test-meho-settings"}}]


@_POSTGRES
def test_the_old_name_stays_a_hook_so_a_plain_upgrade_takes_no_object_over(
    core_postgres: bool,
) -> None:
    """An older chart made test-meho-config as a hook. Helm checks who owns
    each new release object before it runs any hook, and refuses one it did
    not make for the release (`invalid ownership metadata`). So the release
    objects never use that name, and the hook keeps the marks it had."""
    docs = _render(*_EXTRAS, *(_CORE_ON if core_postgres else []))

    assert _hook(_config_maps(docs)["test-meho-config"]) == {
        "helm.sh/hook": "pre-install,pre-upgrade",
        "helm.sh/hook-weight": "-20",
        "helm.sh/hook-delete-policy": "before-hook-creation",
    }
    release_names = {(d["kind"], d["metadata"]["name"]) for d in docs if not _hook(d)}
    assert ("ConfigMap", "test-meho-config") not in release_names


@_POSTGRES
def test_no_hooks_still_renders_the_settings_and_the_checksum(core_postgres: bool) -> None:
    extra = [*(_CORE_ON if core_postgres else []), "--no-hooks"]
    docs = _render(*extra)
    changed = _render(*extra, "--set", "config.keycloakAudience=other-audience")

    assert _config_maps(docs)["test-meho-settings"]["data"]["KEYCLOAK_AUDIENCE"] == "meho-backplane"
    assert (
        _config_maps(changed)["test-meho-settings"]["data"]["KEYCLOAK_AUDIENCE"] == "other-audience"
    )
    assert "test-meho-config" not in _config_maps(docs)
    assert _migrate_jobs(docs) == []
    # The pod restarts when the settings change, and only then.
    checksums = [
        _deployment_annotations(r)["checksum/config"] for r in (docs, _render(*extra), changed)
    ]
    assert checksums[0] == checksums[1]
    assert checksums[0] != checksums[2]


def _deployment_annotations(docs: list[dict[str, Any]]) -> dict[str, str]:
    (deployment,) = [
        d
        for d in docs
        if d["kind"] == "Deployment" and d["metadata"]["labels"]["app.kubernetes.io/name"] == "meho"
    ]
    annotations: dict[str, str] = deployment["spec"]["template"]["metadata"]["annotations"]
    return annotations


def test_the_migration_job_reads_the_hook_configmap() -> None:
    """The Job runs before Helm creates or changes test-meho-settings, so it
    reads the hook test-meho-config, with the same data, made just before."""
    docs = _render(*_EXTRAS, "--set", "config.keycloakAudience=other-audience")
    maps = _config_maps(docs)
    (job,) = _migrate_jobs(docs)

    assert maps["test-meho-config"]["data"] == maps["test-meho-settings"]["data"]
    assert maps["test-meho-config"]["data"]["KEYCLOAK_AUDIENCE"] == "other-audience"
    assert job["spec"]["template"]["spec"]["containers"][0]["envFrom"] == [
        {"configMapRef": {"name": "test-meho-config"}}
    ]
    assert int(_hook(maps["test-meho-config"])["helm.sh/hook-weight"]) < int(
        _hook(job)["helm.sh/hook-weight"]
    )


@_POSTGRES
def test_no_hook_reads_settings_that_do_not_exist_yet(core_postgres: bool) -> None:
    """On a first install no release object exists while hooks run, and the
    hook test-meho-config exists only from weight -20 on."""
    docs = _render(*_EXTRAS, *(_CORE_ON if core_postgres else []))

    for doc in docs:
        hook = _hook(doc)
        if doc["kind"] == "ConfigMap" or not {"pre-install", "pre-upgrade"} & set(
            hook.get("helm.sh/hook", "").split(",")
        ):
            continue
        text = yaml.safe_dump(doc)
        name = doc["metadata"]["name"]
        assert "test-meho-settings" not in text, name
        if "test-meho-config" in text:
            assert int(hook.get("helm.sh/hook-weight", "0")) > -20, name


def test_the_built_in_postgres_keeps_the_hook_configmap_up_to_date() -> None:
    """An install from an older chart has test-meho-config. It gets the new
    settings, so nothing that reads it sees old values."""
    maps = _config_maps(_render(*_CORE_ON, "--set", "config.keycloakAudience=other-audience"))

    assert maps["test-meho-config"]["data"] == maps["test-meho-settings"]["data"]
    assert maps["test-meho-config"]["data"]["KEYCLOAK_AUDIENCE"] == "other-audience"


def test_two_releases_in_one_namespace_get_their_own_settings() -> None:
    first = _config_maps(_render(release="first"))
    second_docs = _render(release="second")
    second = _config_maps(second_docs)

    assert {"first-meho-config", "first-meho-settings"} <= first.keys()
    assert {"second-meho-config", "second-meho-settings"} <= second.keys()
    assert not first.keys() & second.keys()
    (job,) = _migrate_jobs(second_docs)
    assert job["spec"]["template"]["spec"]["containers"][0]["envFrom"] == [
        {"configMapRef": {"name": "second-meho-config"}}
    ]
    assert _backplane_pod(second_docs)["containers"][0]["envFrom"] == [
        {"configMapRef": {"name": "second-meho-settings"}}
    ]
