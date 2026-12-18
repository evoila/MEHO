# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Chart-render checks: a bring-your-own install sets Keycloak and GSM once.

The chart had two keys for each of these: `keycloak.issuer` and
`config.keycloakIssuerUrl`, `keycloak.audience` and `config.keycloakAudience`,
`gsm.project` and `config.gsmProject`. Only the `config.*` keys reached the
pods, but the schema asked for both issuers. Now the `keycloak.*` and `gsm.*`
keys are enough. A `config.*` key that is set still wins, so an install that
sets both renders exactly as before.

`gsm.allowedProjects` renders as `GSM_PARAM_ALLOWED_PROJECTS`. Left empty on
a `gsm.enabled` install it allows the project MEHO reads, so a new GSM install
does not refuse its own targets. Without `gsm.enabled` nothing is rendered
and the backplane's empty default (no project allowed) holds.

Skips where `helm` is absent; CI sets `MEHO_REQUIRE_HELM=1` to fail instead.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

# backend/tests/<this> → parents[2] == repo root
_REPO_ROOT = Path(__file__).resolve().parents[2]
_CHART_DIR = _REPO_ROOT / "deploy" / "charts" / "meho"
_EXAMPLES = _REPO_ROOT / "deploy" / "values-examples"
_CONFIGMAP = "templates/configmap.yaml"

# Bring-your-own values that pass the schema, WITHOUT any Keycloak issuer
# or audience: each test sets the keys it checks.
_BASE = [
    "--namespace", "default",
    "--set", "corePostgres.enabled=false",
    "--set", "coreKeycloak.enabled=false",
    "--set", "coreVault.enabled=false",
    "--set", "image.tag=test",
    "--set", "ingress.host=meho.test",
    "--set", "ingress.tls.secretName=meho-tls",
    "--set", "postgres.credentialsSecret=meho-postgres",
    "--set", "vault.address=https://vault.test",
    "--set", "config.vaultAddr=https://vault.test",
    "--set", "networkPolicy.postgresCIDR=10.0.1.0/24",
    "--set", "networkPolicy.vaultCIDR=10.0.2.0/24",
    "--set", "networkPolicy.keycloakCIDR=10.0.3.0/24",
]  # fmt: skip
_ISSUER = "https://keycloak.test/realms/meho"
_WITH_ISSUER = ["--set", f"keycloak.issuer={_ISSUER}"]
# A Vault-free GSM install that names its project once, in `gsm.project`.
_GSM = [
    "--set", "config.vaultAddr=",
    "--set", "config.credentialBackend=gsm",
    "--set", "gsm.enabled=true",
    "--set", "gsm.project=proj-a",
]  # fmt: skip

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None and os.environ.get("MEHO_REQUIRE_HELM") != "1",
    reason="helm not installed; set MEHO_REQUIRE_HELM=1 to fail instead of skip",
)


def _helm(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["helm", "template", "test", str(_CHART_DIR), *_BASE, *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _config(*args: str) -> dict[str, str]:
    """The ConfigMap `data` of a render that must succeed."""
    result = _helm(*args, "--show-only", _CONFIGMAP)
    assert result.returncode == 0, result.stderr
    return cast("dict[str, str]", yaml.safe_load(result.stdout)["data"])


def _fails(*args: str) -> str:
    """The error text of a render that must fail."""
    result = _helm(*args)
    assert result.returncode != 0, "render passed but should fail"
    return result.stderr


def _backplane_env(*args: str) -> list[dict[str, Any]]:
    result = _helm(*args, "--show-only", "templates/deployment.yaml")
    assert result.returncode == 0, result.stderr
    deployment = yaml.safe_load(result.stdout)
    containers = deployment["spec"]["template"]["spec"]["containers"]
    return cast("list[dict[str, Any]]", containers[0]["env"])


# --- Keycloak ---------------------------------------------------------------


def test_keycloak_issuer_alone_is_enough() -> None:
    """`keycloak.issuer` alone sets the issuer; the audience is `keycloak.audience`."""
    data = _config(*_WITH_ISSUER)
    assert data["KEYCLOAK_ISSUER_URL"] == _ISSUER
    assert data["KEYCLOAK_AUDIENCE"] == "meho-backplane"


def test_keycloak_audience_comes_from_keycloak_block() -> None:
    data = _config(*_WITH_ISSUER, "--set", "keycloak.audience=my-backplane")
    assert data["KEYCLOAK_AUDIENCE"] == "my-backplane"


def test_config_issuer_alone_still_works() -> None:
    """An install that set only `config.keycloakIssuerUrl` now passes too."""
    data = _config("--set", f"config.keycloakIssuerUrl={_ISSUER}")
    assert data["KEYCLOAK_ISSUER_URL"] == _ISSUER


def test_config_keys_win_when_both_are_set() -> None:
    """Old installs set both: the `config.*` value is still the one rendered."""
    data = _config(
        "--set", "keycloak.issuer=https://other.test/realms/x",
        "--set", f"config.keycloakIssuerUrl={_ISSUER}",
        "--set", "keycloak.audience=meho-backplane",
        "--set", "config.keycloakAudience=legacy-aud",
    )  # fmt: skip
    assert data["KEYCLOAK_ISSUER_URL"] == _ISSUER
    assert data["KEYCLOAK_AUDIENCE"] == "legacy-aud"


def test_no_issuer_anywhere_fails() -> None:
    assert "issuer" in _fails().lower()


@pytest.mark.parametrize("audience", ["", "null"])
def test_empty_audience_everywhere_fails(audience: str) -> None:
    """An empty `keycloak.audience` with no `config.keycloakAudience` is refused."""
    _fails(*_WITH_ISSUER, "--set", f"keycloak.audience={audience}")


@pytest.mark.parametrize(
    "bad",
    [
        ["--set", "config.keycloakIssuerUrl=meho"],  # alone
        ["--set", "config.keycloakIssuerUrl=meho", *_WITH_ISSUER],  # wins over a good issuer
        ["--set", "keycloak.issuer=meho"],
    ],
)
def test_issuer_that_is_not_a_url_fails(bad: list[str]) -> None:
    _fails(*bad)


def test_issuer_of_wrong_type_fails() -> None:
    _fails("--set", "keycloak.issuer=123", "--set-string", "config.keycloakIssuerUrl=")
    _fails("--set", "keycloak.issuer[0]=a")


# --- GSM project and allowed projects --------------------------------------


def test_gsm_project_alone_sets_project_and_allowed_list() -> None:
    data = _config(*_WITH_ISSUER, *_GSM)
    assert data["GSM_PROJECT"] == "proj-a"
    assert data["GSM_PARAM_ALLOWED_PROJECTS"] == "proj-a"


def test_config_gsm_project_wins_and_is_the_allowed_default() -> None:
    """An old install with a different `config.gsmProject` keeps reading it."""
    data = _config(*_WITH_ISSUER, *_GSM, "--set", "config.gsmProject=proj-b")
    assert data["GSM_PROJECT"] == "proj-b"
    assert data["GSM_PARAM_ALLOWED_PROJECTS"] == "proj-b"


def test_allowed_projects_list_replaces_the_default() -> None:
    data = _config(*_WITH_ISSUER, *_GSM, "--set", "gsm.allowedProjects={proj-c,proj-d}")
    assert data["GSM_PROJECT"] == "proj-a"
    assert data["GSM_PARAM_ALLOWED_PROJECTS"] == "proj-c,proj-d"


def test_vault_install_renders_no_allowed_list() -> None:
    """A default Vault install is unchanged: no list, so no project is allowed."""
    data = _config(*_WITH_ISSUER)
    assert data["GSM_PROJECT"] == ""
    assert "GSM_PARAM_ALLOWED_PROJECTS" not in data


def test_disabled_gsm_block_does_not_leak_its_project() -> None:
    """`gsm.project` on a Vault install with `gsm.enabled: false` stays inert."""
    data = _config(*_WITH_ISSUER, "--set", "gsm.project=proj-a")
    assert data["GSM_PROJECT"] == ""
    assert "GSM_PARAM_ALLOWED_PROJECTS" not in data


def test_vault_install_may_list_allowed_projects() -> None:
    data = _config(*_WITH_ISSUER, "--set", "gsm.allowedProjects={proj-x}")
    assert data["GSM_PARAM_ALLOWED_PROJECTS"] == "proj-x"


def test_extra_env_still_wins_over_the_configmap() -> None:
    """`extraEnv` is container `env`, which beats the ConfigMap in `envFrom`."""
    args = (
        *_WITH_ISSUER, *_GSM,
        "--set", "extraEnv[0].name=GSM_PARAM_ALLOWED_PROJECTS",
        "--set", "extraEnv[0].value=proj-z",
    )  # fmt: skip
    assert _config(*args)["GSM_PARAM_ALLOWED_PROJECTS"] == "proj-a"
    env = {e["name"]: e.get("value") for e in _backplane_env(*args)}
    assert env["GSM_PARAM_ALLOWED_PROJECTS"] == "proj-z"


def test_gsm_backend_without_a_project_still_fails() -> None:
    _fails(*_WITH_ISSUER, *_GSM, "--set", "gsm.project=")


@pytest.mark.parametrize(
    "bad",
    [
        ["--set", "gsm.allowedProjects={proj-a\\,proj-b}"],  # comma inside one entry
        ["--set", "gsm.allowedProjects[0]="],  # empty entry
        ["--set", "gsm.allowedProjects[0]=a b"],  # whitespace
        ["--set", "gsm.allowedProjects={proj-a,proj-a}"],  # duplicate
        ["--set", "gsm.allowedProjects=proj-a"],  # a string, not a list
        ["--set", "gsm.allowedProjects[0]=1"],  # a number, not a string
    ],
)
def test_bad_allowed_projects_fail(bad: list[str]) -> None:
    _fails(*_WITH_ISSUER, *_GSM, *bad)


@pytest.mark.parametrize("key", ["gsm.project", "config.gsmProject"])
@pytest.mark.parametrize("project", ["proj-a\\,proj-b", "proj-a proj-b", " "])
def test_gsm_project_with_comma_or_space_fails(key: str, project: str) -> None:
    """One project only: a comma or space would widen the default allowed list."""
    _fails(*_WITH_ISSUER, *_GSM, "--set-string", f"{key}={project}")


@pytest.mark.parametrize("key", ["gsm.project", "config.gsmProject"])
def test_template_refuses_a_comma_without_the_schema(key: str) -> None:
    """The template checks the project too, for a render that skips the schema."""
    err = _fails(*_WITH_ISSUER, *_GSM, "--skip-schema-validation", "--set", f"{key}=a\\,b")
    assert "comma or a space" in err


# --- Shipped examples -------------------------------------------------------


@pytest.mark.parametrize("name", ["values-gsm-example.yaml", "values-gsm-wif-example.yaml"])
def test_gsm_examples_set_each_value_once(name: str) -> None:
    path = _EXAMPLES / name
    values = yaml.safe_load(path.read_text())
    assert "keycloakIssuerUrl" not in values["config"]
    assert "gsmProject" not in values["config"]
    assert not any(e["name"] == "GSM_PARAM_ALLOWED_PROJECTS" for e in values.get("extraEnv", []))
    data = _config("-f", str(path), "--set", "image.tag=test")
    assert data["KEYCLOAK_ISSUER_URL"] == values["keycloak"]["issuer"]
    assert data["GSM_PROJECT"] == values["gsm"]["project"]
    assert data["GSM_PARAM_ALLOWED_PROJECTS"] == values["gsm"]["project"]
