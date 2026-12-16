# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The docs tools answer a hidden target like a name no target has (adversary pass).

The world of ``tests/test_mcp_tools_docs.py``: a ``vcenter-01`` target
(alias ``vc1``) that a hosted agent's connector list hides. Each test names
it in ONE other way than the test there (by the alias, in upper case, by the
start of its name, or by a near-miss spelling), through ``search_docs`` or
``ask_docs``, and compares the refusal field by field with the one for a
value no target has. The corpus gets no search.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.mcp.handlers import handle_tools_call
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.operations._target_connector_limit import connector_limit
from tests.mcp_test_fixtures import (
    isolated_registry,
    required_settings_env,
    seed_doc_collection,
)
from tests.test_mcp_tools_docs import (
    _CORPUS_SEAM,
    _ENTITLED,
    _REGISTRY_ONLY,
    _SAMPLE_CHUNK,
    _SOFT_SCOPE_ON,
    _fake_corpus,
    _operator,
    _seed_target,
)

# The fixtures this module takes from the docs test fixtures (autouse ones).
__all__ = ["isolated_registry", "required_settings_env"]


async def _refusal(operator: Operator, tool: str, target: str) -> dict[str, Any]:
    arguments: dict[str, Any] = {"collection": "vmware", "target": target}
    arguments["query" if tool == "search_docs" else "question"] = "upgrade pre-check fails"
    with pytest.raises(McpInvalidParamsError) as refused:
        await handle_tools_call(operator, {"name": tool, "arguments": arguments})
    return {"message": str(refused.value), "data": refused.value.data}


@pytest.mark.parametrize("tool", ["search_docs", "ask_docs"])
@pytest.mark.parametrize(
    ("hidden", "none"),
    [
        ("vc1", "vc9"),
        ("VCENTER-01", "VCENTER-ZZ"),
        ("vcenter-0", "vcenter-z"),
        ("vcentr-01", "vcentr-zz"),
    ],
    ids=["alias", "upper-name", "start", "misspelled"],
)
async def test_a_docs_tool_answers_a_hidden_target_named_another_way_like_no_target(
    tool: str, hidden: str, none: str
) -> None:
    await seed_doc_collection(backend=_SOFT_SCOPE_ON)
    await _seed_target()
    operator = _operator(role=TenantRole.OPERATOR, capabilities=_ENTITLED)
    fake = _fake_corpus(_SAMPLE_CHUNK)

    with patch(_CORPUS_SEAM, new=fake), connector_limit(_REGISTRY_ONLY):
        for_hidden = await _refusal(operator, tool, hidden)
        for_none = await _refusal(operator, tool, none)

    assert json.dumps(for_hidden).replace(hidden, "<t>") == json.dumps(for_none).replace(
        none, "<t>"
    )
    assert "vcenter-01" not in json.dumps(for_hidden).replace(hidden, "<t>")
    searched: dict[str, Any] = fake.captured
    assert searched == {}
