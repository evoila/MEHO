# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Install variables that MEHO no longer reads (``meho_backplane.removed_variables``).

* No file of the product code names a removed variable, except the list of
  the start step. The old switch module and the old sandbox module are gone,
  and the settings have no field of a removed variable.
* A start with a removed variable set writes one warning for each one, and
  MEHO starts.
* A start with one of the three stopping variables set to a true value
  stops, and the message names the variable and the upgrade notes. Before
  it stops, it writes the warning of every variable that is set.
* The five policy operations are registered on every install.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from structlog.testing import capture_logs

from meho_backplane.connectors.policy.apply import (
    POLICY_APPLY_OP_ID,
    register_policy_apply_operation,
)
from meho_backplane.connectors.policy.classify import (
    POLICY_CLASSIFY_OP_ID,
    register_policy_classify_operation,
)
from meho_backplane.connectors.policy.op_edit import (
    POLICY_OP_EDIT_OP_ID,
    POLICY_OP_REMOVE_OVERRIDE_OP_ID,
    register_policy_op_edit_operations,
)
from meho_backplane.connectors.policy.preview import (
    POLICY_CLASSIFY_PREVIEW_OP_ID,
    register_policy_classify_preview_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.main import app
from meho_backplane.removed_variables import (
    REMOVED_VARIABLES,
    STOPS_WHEN_TRUE,
    UPGRADE_NOTES_URL,
    RemovedVariableError,
    check_removed_variables,
    removed_variable_sentence,
)
from meho_backplane.settings import Settings, get_settings

_SRC = Path(__file__).resolve().parents[2] / "src" / "meho_backplane"

#: The one file that may name the removed variables: the list of the start step.
_THE_LIST = _SRC / "removed_variables.py"

#: The settings fields that went with the variables.
_REMOVED_FIELDS = (
    "custom_policy",
    "policy_classification",
    "policy_engine_shadow",
    "policy_approver_routing",
    "approval_allow_self_approval",
    "approval_allow_delegated_decision",
    "service_grant_delete_shaped_patterns",
    "sandbox_mode",
    "sandbox_mode_confirm",
    "sandbox_delete_grants_from_api",
    "mcp_reveal_fetch",
    "fresh_sign_in_max_age_seconds",
    "approval_sign_in_level",
    "agent_grant_required",
)

#: The upgrade row that names every removed variable.
_ROW = (
    Path(__file__).resolve().parents[3]
    / "docs"
    / "upgrade-rows"
    / "v0.50.0"
    / "removed-variables-start-warning.md"
)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    for name in REMOVED_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# No product file names a removed variable
# ---------------------------------------------------------------------------


def _name_pattern() -> re.Pattern[str]:
    """A removed variable as a whole name, so a longer name does not hide a shorter one."""
    names = sorted(REMOVED_VARIABLES, key=len, reverse=True)
    return re.compile(r"(?<![A-Z0-9_])(?:" + "|".join(map(re.escape, names)) + r")(?![A-Z0-9_])")


def _files_that_name_one(files: dict[str, str]) -> list[str]:
    pattern = _name_pattern()
    found: list[str] = []
    for name, text in sorted(files.items()):
        for number, line in enumerate(text.splitlines(), start=1):
            hit = pattern.search(line)
            if hit is not None:
                found.append(f"{name}:{number}: {hit.group(0)}")
    return found


def _product_files() -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted(_SRC.rglob("*")):
        if not path.is_file() or path == _THE_LIST or "__pycache__" in path.parts:
            continue
        try:
            files[str(path.relative_to(_SRC))] = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
    return files


def test_no_product_file_names_a_removed_variable() -> None:
    found = _files_that_name_one(_product_files())
    assert not found, (
        "These files name an install variable that MEHO no longer reads. Only "
        "removed_variables.py may name one:\n" + "\n".join(found)
    )


def test_the_search_reads_the_product_files() -> None:
    """The search is not empty by mistake: it reads the settings and a template."""
    files = _product_files()
    assert "settings.py" in files
    assert any(name.endswith(".html") for name in files)
    assert "removed_variables.py" not in files
    assert len(files) > 1000


@pytest.mark.parametrize("name", sorted(REMOVED_VARIABLES))
def test_the_search_finds_each_name(name: str) -> None:
    files = {
        "code.py": f'value = os.environ.get("{name}")\n',
        "text.html": f"{{#- only with {name} on -#}}\n",
    }
    assert _files_that_name_one(files) == [f"code.py:1: {name}", f"text.html:1: {name}"]


def test_the_search_tells_a_longer_name_from_a_shorter_one() -> None:
    files = {
        "a.py": "MEHO_SANDBOX_MODE_CONFIRM\n",
        "b.py": "MY_CUSTOM_POLICY_NOTE and CUSTOM_POLICYX\n",
        "c.py": "YOLO_MODE and PER_ACTION_SIGN_IN_MAX_AGE_SECONDS\n",
    }
    assert _files_that_name_one(files) == ["a.py:1: MEHO_SANDBOX_MODE_CONFIRM"]


def test_the_old_switch_and_sandbox_modules_are_gone() -> None:
    assert not (_SRC / "policy" / "switches.py").exists()
    assert not (_SRC / "sandbox_mode.py").exists()


@pytest.mark.parametrize("field", _REMOVED_FIELDS)
def test_the_settings_have_no_field_of_a_removed_variable(field: str) -> None:
    assert field not in Settings.model_fields


def test_every_name_of_the_list_has_what_replaces_it() -> None:
    assert set(STOPS_WHEN_TRUE) <= set(REMOVED_VARIABLES)
    assert set(STOPS_WHEN_TRUE) == {
        "POLICY_APPROVER_ROUTING",
        "CUSTOM_POLICY",
        "POLICY_CLASSIFICATION",
    }
    for name, replacement in REMOVED_VARIABLES.items():
        assert replacement.strip(), name
        assert removed_variable_sentence(name) == f"{name} is no longer read: {replacement}."


# ---------------------------------------------------------------------------
# The start step
# ---------------------------------------------------------------------------


def _warnings(logs: list[dict[str, object]]) -> list[dict[str, object]]:
    return [entry for entry in logs if entry.get("event") == "removed_install_variable"]


def test_no_removed_variable_set_writes_no_warning() -> None:
    with capture_logs() as logs:
        assert check_removed_variables({"YOLO_MODE": "true", "KEYCLOAK_AUDIENCE": "x"}) == []
    assert _warnings(logs) == []


def test_a_set_variable_and_a_false_switch_give_two_warnings() -> None:
    env = {"MEHO_SANDBOX_MODE": "true", "CUSTOM_POLICY": "false"}
    with capture_logs() as logs:
        assert check_removed_variables(env) == ["CUSTOM_POLICY", "MEHO_SANDBOX_MODE"]
    found = _warnings(logs)
    assert [(entry["variable"], entry["log_level"]) for entry in found] == [
        ("CUSTOM_POLICY", "warning"),
        ("MEHO_SANDBOX_MODE", "warning"),
    ]
    assert found[0]["note"] == removed_variable_sentence("CUSTOM_POLICY")
    assert found[1]["note"] == removed_variable_sentence("MEHO_SANDBOX_MODE")
    assert "test mode (YOLO_MODE" in str(found[1]["note"])


@pytest.mark.parametrize("name", sorted(REMOVED_VARIABLES))
def test_each_removed_variable_gets_its_own_warning(name: str) -> None:
    with capture_logs() as logs:
        assert check_removed_variables({name: "some value"}) == [name]
    (entry,) = _warnings(logs)
    assert entry["note"] == f"{name} is no longer read: {REMOVED_VARIABLES[name]}."


@pytest.mark.parametrize("name", sorted(STOPS_WHEN_TRUE))
@pytest.mark.parametrize("value", ["true", "TRUE", " True ", "1", "yes", "on"])
def test_a_stopping_variable_set_to_a_true_value_stops_the_start(name: str, value: str) -> None:
    with capture_logs() as logs, pytest.raises(RemovedVariableError) as stopped:
        check_removed_variables({name: value})
    message = str(stopped.value)
    assert message.startswith(f"{name} is set to a true value, but MEHO no longer reads it")
    assert UPGRADE_NOTES_URL in message
    assert f"upgrade note of release 0.50.0 for {name}" in message
    assert "take the variable out of the install settings, then start again" in message
    assert STOPS_WHEN_TRUE[name] in message
    (entry,) = _warnings(logs)
    assert (entry["variable"], entry["log_level"]) == (name, "warning")
    assert entry["note"] == removed_variable_sentence(name)


@pytest.mark.parametrize("name", sorted(STOPS_WHEN_TRUE))
@pytest.mark.parametrize("value", ["false", "FALSE", "0", "no", "off", "", "maybe", "2"])
def test_a_stopping_variable_with_any_other_value_passes_with_the_warning(
    name: str, value: str
) -> None:
    with capture_logs() as logs:
        assert check_removed_variables({name: value}) == [name]
    assert [entry["variable"] for entry in _warnings(logs)] == [name]


@pytest.mark.parametrize("name", sorted(set(REMOVED_VARIABLES) - set(STOPS_WHEN_TRUE)))
def test_any_other_removed_variable_never_stops_the_start(name: str) -> None:
    assert check_removed_variables({name: "true"}) == [name]


def test_two_stopping_variables_are_both_named() -> None:
    env = {"CUSTOM_POLICY": "true", "POLICY_APPROVER_ROUTING": "1", "MEHO_SANDBOX_MODE": "true"}
    with pytest.raises(RemovedVariableError) as stopped:
        check_removed_variables(env)
    message = str(stopped.value)
    assert "CUSTOM_POLICY is set to a true value" in message
    assert "POLICY_APPROVER_ROUTING is set to a true value" in message
    assert "POLICY_CLASSIFICATION is set" not in message


def test_a_start_that_stops_first_warns_about_every_set_variable() -> None:
    env = {
        "CUSTOM_POLICY": "true",
        "POLICY_CLASSIFICATION": "false",
        "MEHO_SANDBOX_MODE": "true",
        "MCP_REVEAL_FETCH": "",
    }
    with capture_logs() as logs, pytest.raises(RemovedVariableError) as stopped:
        check_removed_variables(env)
    found = _warnings(logs)
    assert [(entry["variable"], entry["log_level"]) for entry in found] == [
        ("CUSTOM_POLICY", "warning"),
        ("POLICY_CLASSIFICATION", "warning"),
        ("MEHO_SANDBOX_MODE", "warning"),
        ("MCP_REVEAL_FETCH", "warning"),
    ]
    assert [entry["note"] for entry in found] == [
        removed_variable_sentence(str(entry["variable"])) for entry in found
    ]
    assert "test mode (YOLO_MODE" in str(found[2]["note"])
    message = str(stopped.value)
    assert "CUSTOM_POLICY is set to a true value" in message
    assert "POLICY_CLASSIFICATION is set" not in message


def test_the_start_step_reads_the_real_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("POLICY_ENGINE_SHADOW", "true")
    assert check_removed_variables() == ["POLICY_ENGINE_SHADOW"]


# ---------------------------------------------------------------------------
# The app start
# ---------------------------------------------------------------------------


def _printed_warnings(output: str) -> list[dict[str, object]]:
    """The warnings of the start step among the JSON log lines the app printed."""
    found: list[dict[str, object]] = []
    for line in output.splitlines():
        if '"removed_install_variable"' not in line:
            continue
        entry = json.loads(line)
        if entry.get("event") == "removed_install_variable":
            found.append(entry)
    return found


def test_the_app_starts_and_warns_twice(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MEHO_SANDBOX_MODE", "true")
    monkeypatch.setenv("CUSTOM_POLICY", "false")
    get_settings.cache_clear()
    capfd.readouterr()
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
    found = _printed_warnings(capfd.readouterr().out)
    assert [(entry["variable"], entry["level"]) for entry in found] == [
        ("CUSTOM_POLICY", "warning"),
        ("MEHO_SANDBOX_MODE", "warning"),
    ]
    assert found[0]["note"] == removed_variable_sentence("CUSTOM_POLICY")
    assert found[1]["note"] == removed_variable_sentence("MEHO_SANDBOX_MODE")


def test_the_app_starts_with_no_warning_on_a_clean_install(
    capfd: pytest.CaptureFixture[str],
) -> None:
    capfd.readouterr()
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
    assert _printed_warnings(capfd.readouterr().out) == []


@pytest.mark.parametrize("name", sorted(STOPS_WHEN_TRUE))
def test_the_app_does_not_start_with_a_stopping_variable_on(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, "true")
    get_settings.cache_clear()
    with pytest.raises(RemovedVariableError) as stopped, TestClient(app):
        pass
    message = str(stopped.value)
    assert name in message
    assert UPGRADE_NOTES_URL in message


def test_the_app_that_does_not_start_prints_the_warning_of_every_set_variable(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CUSTOM_POLICY", "true")
    monkeypatch.setenv("MEHO_SANDBOX_MODE", "true")
    get_settings.cache_clear()
    capfd.readouterr()
    with pytest.raises(RemovedVariableError) as stopped, TestClient(app):
        pass
    assert "CUSTOM_POLICY is set to a true value" in str(stopped.value)
    found = _printed_warnings(capfd.readouterr().out)
    assert [(entry["variable"], entry["level"]) for entry in found] == [
        ("CUSTOM_POLICY", "warning"),
        ("MEHO_SANDBOX_MODE", "warning"),
    ]
    assert found[0]["note"] == removed_variable_sentence("CUSTOM_POLICY")
    assert found[1]["note"] == removed_variable_sentence("MEHO_SANDBOX_MODE")


# ---------------------------------------------------------------------------
# The policy operations are there on every install
# ---------------------------------------------------------------------------


_POLICY_OPS = {
    POLICY_APPLY_OP_ID,
    POLICY_CLASSIFY_OP_ID,
    POLICY_CLASSIFY_PREVIEW_OP_ID,
    POLICY_OP_EDIT_OP_ID,
    POLICY_OP_REMOVE_OVERRIDE_OP_ID,
}


@pytest.mark.asyncio
async def test_the_five_policy_ops_register_on_every_install() -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.25] * 384
    embedding.encode.return_value = [[0.25] * 384]
    embedding.dimension = 384
    await register_policy_apply_operation(embedding_service=embedding)
    await register_policy_classify_operation(embedding_service=embedding)
    await register_policy_classify_preview_operation(embedding_service=embedding)
    await register_policy_op_edit_operations(embedding_service=embedding)
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(EndpointDescriptor.op_id).where(EndpointDescriptor.op_id.in_(_POLICY_OPS))
        )
    assert set(rows.scalars()) == _POLICY_OPS


# ---------------------------------------------------------------------------
# The list and its upgrade row
# ---------------------------------------------------------------------------


def test_the_agent_grant_variable_gets_its_warning() -> None:
    assert removed_variable_sentence("AGENT_GRANT_REQUIRED") == (
        "AGENT_GRANT_REQUIRED is no longer read: an agent needs a matching grant on every "
        "install; nothing replaces this variable."
    )
    with capture_logs() as logs:
        found = check_removed_variables({"AGENT_GRANT_REQUIRED": "on"})
    assert found == ["AGENT_GRANT_REQUIRED"]
    assert [log["variable"] for log in logs] == ["AGENT_GRANT_REQUIRED"]


def test_the_upgrade_row_names_every_variable_of_the_list() -> None:
    row = _ROW.read_text(encoding="utf-8")
    assert [name for name in REMOVED_VARIABLES if f"`{name}`" not in row] == []
