# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The chart renders the three knowledge search switches into the config map.

``KB_SEARCH_WORD_HINT``, ``KB_WIKI_FILTERED_SEARCH`` and
``KB_WIKI_INTERLEAVE`` are on by default, in the chart and in the code. A
Helm value turns each off. The chart sets no value for the other seven
switches that are on by default, so a Helm install gets the code default.

Skips when ``helm`` is absent; CI sets ``MEHO_REQUIRE_HELM=1`` so there
it fails instead.
"""

from __future__ import annotations

import os
import shutil

import pytest

from meho_backplane.settings import Settings
from tests.test_chart_knowledge_settings_values import (
    _config_map_data,
    _helm_template,
)

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None and os.environ.get("MEHO_REQUIRE_HELM") != "1",
    reason="helm not installed; set MEHO_REQUIRE_HELM=1 to fail instead of skip",
)

_SWITCHES = [
    ("kbSearchWordHint", "KB_SEARCH_WORD_HINT", "kb_search_word_hint"),
    ("kbWikiFilteredSearch", "KB_WIKI_FILTERED_SEARCH", "kb_wiki_filtered_search"),
    ("kbWikiInterleave", "KB_WIKI_INTERLEAVE", "kb_wiki_interleave"),
]

#: The other seven switches that are on by default. The chart has no value for them.
_CODE_DEFAULT_SWITCHES = [
    "APPROVAL_RETRY_OWN_AUDIT_ROW",
    "APPROVAL_SAME_CALL_REUSE",
    "AUDIT_SECRET_READ_AS",
    "EMBEDDING_MODEL_HEALTH_CHECK",
    "K8S_APPLY_ONE_APPROVAL_HINT",
    "K8S_APPLY_PREVIEW_DRY_RUN",
    "KB_SEARCH_PLAIN_SENTENCES",
]


def test_defaults_render_all_three_switches_on() -> None:
    result = _helm_template()
    assert result.returncode == 0, result.stderr
    data = _config_map_data(result.stdout)
    for _value, env, _field in _SWITCHES:
        assert data[env] == "true"


@pytest.mark.parametrize(("_value", "_env", "field"), _SWITCHES)
def test_chart_default_is_the_code_default(_value: str, _env: str, field: str) -> None:
    assert Settings.model_fields[field].default is True


@pytest.mark.parametrize("env", _CODE_DEFAULT_SWITCHES)
def test_chart_leaves_the_other_seven_switches_to_the_code_default(env: str) -> None:
    """The chart sets no value for them, so a Helm install gets the code default: on."""
    result = _helm_template()
    assert result.returncode == 0, result.stderr
    assert env not in _config_map_data(result.stdout)
    assert f"name: {env}" not in result.stdout
    assert Settings.model_fields[env.lower()].default is True


@pytest.mark.parametrize(("value", "env", "field"), _SWITCHES)
def test_value_false_turns_one_switch_off(value: str, env: str, field: str) -> None:
    result = _helm_template("--set-string", f"config.{value}=false")
    assert result.returncode == 0, result.stderr
    data = _config_map_data(result.stdout)
    assert data[env] == "false"
    for _other_value, other_env, _f in _SWITCHES:
        if other_env != env:
            assert data[other_env] == "true"


@pytest.mark.parametrize(("value", "_env", "_field"), _SWITCHES)
def test_switch_takes_only_true_or_false(value: str, _env: str, _field: str) -> None:
    result = _helm_template("--set-string", f"config.{value}=maybe")
    assert result.returncode != 0
    assert value in result.stderr
