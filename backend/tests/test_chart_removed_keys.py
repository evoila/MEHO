# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Chart-render checks for the removed policy and sandbox keys, and for test mode.

The chart has no key of an old policy switch and no sandbox mode key:
``config.policy.*``, ``sandboxMode.*`` and ``config.approvalAllowSelfApproval``
are gone, because MEHO no longer reads their install variables. Helm
refuses a values file that still sets one of them ("additional properties
... not allowed"), so an upgrade with such a file does not run. No render
holds an install variable of a removed key, and the install notes say
nothing about sandbox mode.

The rule "an agent with no grant is refused" has no chart key either:
Helm refuses ``config.agentGrantRequired`` like any key it does not know,
and no render holds ``AGENT_GRANT_REQUIRED``.

Two sign-in keys stay and render as they did:
``config.freshSignInMaxAgeSeconds`` and ``config.approvalSignInLevel``.
Skips where ``helm`` is absent unless ``MEHO_REQUIRE_HELM=1``.

Test mode (``config.yoloMode``) renders ``YOLO_MODE`` and
``YOLO_MODE_ROBOT_SUB`` only when it is on, and the render fails without
a robot login or with the retired ``config.approvalAllowDelegatedDecision``.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

_CHART_DIR = Path(__file__).resolve().parents[2] / "deploy" / "charts" / "meho"
_HOST = "meho.test"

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
    f"ingress.host={_HOST}",
    "--set",
    "ingress.tls.secretName=meho-tls",
    "--set",
    "postgres.credentialsSecret=meho-postgres",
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

_YOLO_ON = ["--set", "config.yoloMode.enabled=true", "--set", "config.yoloMode.robotSub=robot-sub"]

_NOTES_PROBE = """apiVersion: v1
kind: ConfigMap
metadata:
  name: notes-probe
data:
  notes: {{ tpl (.Files.Get "notes-probe.txt") . | quote }}
"""

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None and os.environ.get("MEHO_REQUIRE_HELM") != "1",
    reason="helm not installed; set MEHO_REQUIRE_HELM=1 to fail instead of skip",
)


def _helm_template(chart: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["helm", "template", "test", str(chart), *_BASE_OVERRIDES, *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def _configmap_data(*extra: str) -> dict[str, Any]:
    result = _helm_template(_CHART_DIR, *extra)
    assert result.returncode == 0, result.stderr
    for doc in yaml.safe_load_all(result.stdout):
        if doc and doc.get("kind") == "ConfigMap" and doc["metadata"]["name"] == "test-meho-config":
            data: dict[str, Any] = doc["data"]
            return data
    raise AssertionError("backplane ConfigMap not found in the rendered chart")


def _render_notes(tmp_path: Path, *extra: str) -> str:
    chart = tmp_path / "meho"
    shutil.copytree(_CHART_DIR, chart)
    shutil.copy(chart / "templates" / "NOTES.txt", chart / "notes-probe.txt")
    (chart / "templates" / "zz-notes-probe.yaml").write_text(_NOTES_PROBE, encoding="utf-8")
    result = _helm_template(chart, "--show-only", "templates/zz-notes-probe.yaml", *extra)
    assert result.returncode == 0, result.stderr
    notes: str = yaml.safe_load(result.stdout)["data"]["notes"]
    return notes


def test_the_install_notes_say_nothing_about_sandbox_mode(tmp_path: Path) -> None:
    notes = _render_notes(tmp_path)
    assert "Next steps:" in notes
    assert "sandbox" not in notes.lower()


# ---------------------------------------------------------------------------
# The keys that stay: each still fills its install variable
# ---------------------------------------------------------------------------

#: Each key that stays, its install variable, the chart default and a set value.
_KEPT_KEYS: dict[str, tuple[str, str, str]] = {
    "config.freshSignInMaxAgeSeconds": ("FRESH_SIGN_IN_MAX_AGE_SECONDS", "900", "600"),
    "config.approvalSignInLevel": ("APPROVAL_SIGN_IN_LEVEL", "auto", "required"),
}


def _nested(key: str, value: Any) -> dict[str, Any]:
    """``a.b.c`` and a value as the nested mapping of a values file."""
    for part in reversed(key.split(".")):
        value = {part: value}
    nested: dict[str, Any] = value
    return nested


def _values_file(tmp_path: Path, values: dict[str, Any]) -> str:
    path = tmp_path / "values.yaml"
    path.write_text(yaml.safe_dump(values), encoding="utf-8")
    return str(path)


def test_default_renders_the_defaults_of_the_keys_that_stay() -> None:
    data = _configmap_data()
    assert {variable: data.get(variable) for variable, _, _ in _KEPT_KEYS.values()} == {
        variable: default for variable, default, _ in _KEPT_KEYS.values()
    }


@pytest.mark.parametrize("key", sorted(_KEPT_KEYS))
def test_a_key_that_stays_fills_its_install_variable(tmp_path: Path, key: str) -> None:
    """A values file that sets the key renders, and only this variable changes."""
    variable, _default, value = _KEPT_KEYS[key]
    before = _configmap_data()
    after = _configmap_data("-f", _values_file(tmp_path, _nested(key, value)))
    assert after[variable] == value
    assert {
        name for name in before.keys() | after.keys() if before.get(name) != after.get(name)
    } == {variable}


# ---------------------------------------------------------------------------
# The keys that are gone: Helm refuses them
# ---------------------------------------------------------------------------

#: Each removed key, a value an old values file could hold, and the name Helm must say.
_REMOVED_KEYS: dict[str, tuple[Any, str]] = {
    "config.approvalAllowSelfApproval": ("false", "approvalAllowSelfApproval"),
    "config.policy.classification": ("false", "policy"),
    "config.policy.engineShadow": ("false", "policy"),
    "config.policy.approverRouting": ("true", "policy"),
    "config.policy.customPolicy": ("true", "policy"),
    "sandboxMode.enabled": (False, "sandboxMode"),
    "sandboxMode.confirmHost": (_HOST, "sandboxMode"),
    "sandboxMode.deleteGrantsFromApi": (True, "sandboxMode"),
}

#: The install variables that the removed keys filled, and the removed
#: agent grant setting, which never had a chart key.
_REMOVED_VARIABLES = (
    "AGENT_GRANT_REQUIRED",
    "APPROVAL_ALLOW_SELF_APPROVAL",
    "CUSTOM_POLICY",
    "MEHO_SANDBOX_DELETE_GRANTS_FROM_API",
    "MEHO_SANDBOX_MODE",
    "MEHO_SANDBOX_MODE_CONFIRM",
    "POLICY_APPROVER_ROUTING",
    "POLICY_CLASSIFICATION",
    "POLICY_ENGINE_SHADOW",
)

#: Helm's refusal of a key the schema does not know. The words differ by Helm version.
_NOT_ALLOWED = re.compile(r"additional propert(?:y|ies)\b.*\bnot allowed", re.IGNORECASE)


@pytest.mark.parametrize("extra", [[], _YOLO_ON], ids=["default", "test mode on"])
def test_no_render_has_an_install_variable_of_a_removed_key(extra: list[str]) -> None:
    data = _configmap_data(*extra)
    assert not [variable for variable in _REMOVED_VARIABLES if variable in data]


@pytest.mark.parametrize("key", sorted(_REMOVED_KEYS))
def test_a_values_file_with_a_removed_key_is_refused(tmp_path: Path, key: str) -> None:
    value, name = _REMOVED_KEYS[key]
    result = _helm_template(_CHART_DIR, "-f", _values_file(tmp_path, _nested(key, value)))
    assert result.returncode != 0, key
    assert result.stdout == "", key
    refusals = [line for line in result.stderr.splitlines() if _NOT_ALLOWED.search(line)]
    assert [line for line in refusals if name in line], result.stderr


@pytest.mark.parametrize("key", sorted(_REMOVED_KEYS))
def test_a_removed_key_on_the_command_line_is_refused(key: str) -> None:
    """``--set`` is refused like a values file, also for an upgrade script that passes it."""
    value, name = _REMOVED_KEYS[key]
    flag = "--set-string" if isinstance(value, str) else "--set"
    shown = value if isinstance(value, str) else str(value).lower()
    result = _helm_template(_CHART_DIR, flag, f"{key}={shown}")
    assert result.returncode != 0, key
    assert name in result.stderr, result.stderr


@pytest.mark.parametrize("value", ["on", "off", "observe"])
def test_a_values_file_with_an_agent_grant_key_is_refused(tmp_path: Path, value: str) -> None:
    """No chart key switches the agent grant rule: Helm says "additional properties"."""
    values = _values_file(tmp_path, _nested("config.agentGrantRequired", value))
    result = _helm_template(_CHART_DIR, "-f", values)
    assert result.returncode != 0
    assert result.stdout == ""
    refusals = [line for line in result.stderr.splitlines() if _NOT_ALLOWED.search(line)]
    assert [line for line in refusals if "agentGrantRequired" in line], result.stderr
    # Without the key the same chart renders.
    assert _helm_template(_CHART_DIR).returncode == 0


def test_the_values_file_and_its_schema_name_no_removed_key() -> None:
    for name in ("values.yaml", "values.schema.json"):
        text = (_CHART_DIR / name).read_text(encoding="utf-8")
        assert "sandboxMode" not in text, name
        assert "approvalAllowSelfApproval" not in text, name
        for variable in _REMOVED_VARIABLES:
            assert variable not in text, (name, variable)


# ---------------------------------------------------------------------------
# Test mode (YOLO_MODE): the other switch for a whole test install
# ---------------------------------------------------------------------------


def test_default_renders_no_test_mode_setting() -> None:
    data = _configmap_data()
    assert "YOLO_MODE" not in data
    assert "YOLO_MODE_ROBOT_SUB" not in data


def test_test_mode_on_renders_both_settings() -> None:
    data = _configmap_data(*_YOLO_ON)
    assert data["YOLO_MODE"] == "true"
    assert data["YOLO_MODE_ROBOT_SUB"] == "robot-sub"


def test_test_mode_on_without_a_robot_login_fails_at_render() -> None:
    result = _helm_template(_CHART_DIR, "--set", "config.yoloMode.enabled=true")
    assert result.returncode != 0
    assert "robotSub" in result.stderr


def test_the_retired_delegated_decision_key_fails_at_render() -> None:
    result = _helm_template(
        _CHART_DIR, "--set-string", "config.approvalAllowDelegatedDecision=true"
    )
    assert result.returncode != 0
    assert "approvalAllowDelegatedDecision" in result.stderr
