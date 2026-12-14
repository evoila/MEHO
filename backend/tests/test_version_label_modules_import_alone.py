# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Each module of the version-label rules imports alone, in a fresh interpreter.

The test process has every module loaded before a test runs, so an import
loop between two modules shows only in a new interpreter. This file starts
one per module, with nothing else loaded: the modules of the version-label
rules, and the first modules of the tools that the tests start in their own
process (the parser bounds check, the retrieval reports and the eval gate).
A module that closes a loop fails here with ``ImportError``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parents[1]

_MODULES = [
    # The modules of the version-label rules.
    "meho_backplane.operations.ingest.version_labels",
    "meho_backplane.operations._version_label_refusal",
    "meho_backplane.operations.ingest.safety_floors",
    "meho_backplane.operations.ingest.spec_corrections",
    "meho_backplane.operations.ingest.op_allowlist",
    "meho_backplane.operations.ingest.catalog",
    "meho_backplane.operations.ingest.delete_review",
    "meho_backplane.operations.ingest.register_ingested",
    "meho_backplane.operations.ingest.stored_posture",
    "meho_backplane.operations.call_level",
    "meho_backplane.operations.gateway_commands",
    "meho_backplane.operations.ingest._upsert",
    "meho_backplane.operations.ingest.pipeline",
    "meho_backplane.operations.ingest.connector_registration",
    "meho_backplane.operations._request_preview",
    "meho_backplane.operations.dispatcher",
    "meho_backplane.api.v1.connectors_ingest",
    "meho_backplane.mcp.tools.connector_ingest",
    # The first modules of the tools that tests start in their own process.
    "meho_backplane.kb.passages",
    "meho_backplane.connectors.pfsense.ops_read",
    "meho_backplane.connectors.linux.ops_storage",
    "meho_backplane.operations.ingest._llm_grouping_internals",
    "meho_backplane.retrieval.retriever",
    "scripts.typed_first_eval",
]


@pytest.mark.parametrize("module", _MODULES)
def test_the_module_imports_in_a_fresh_interpreter(module: str) -> None:
    done = subprocess.run(
        [sys.executable, "-c", f"import {module}"],
        cwd=_BACKEND,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert done.returncode == 0, done.stderr
