# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The console preview shows the level in force on every status that has one (#8077).

The CLI, REST and MCP previews give ``safety_level`` (the level MEHO
decides the call at) and ``registered_level`` (the operation's own level)
also when the preview is ``unavailable`` or an ``error``. The console shows
them in those cases too, and names the registered level when it is lower.

All names and values are made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from meho_backplane.ui.templating import get_templates

_LEVELS = {"safety_level": "dangerous", "registered_level": "caution"}
_ENVELOPES = {
    "ok": {
        "status": "ok",
        "method": "COMPOSITE",
        "resolved_path": "vault.composite.lvl_write_run",
        "query": None,
        "redacted_body": None,
    },
    "unavailable": {
        "status": "unavailable",
        "error": "This operation sends no HTTP request.",
        "extras": {"error_code": "not_http_ingested"},
    },
    "error": {
        "status": "error",
        "error": "The params do not match the schema.",
        "extras": {"error_code": "invalid_params"},
    },
}


def _render(envelope: dict[str, Any]) -> str:
    return (
        get_templates()
        .env.get_template("operations/_preview.html")
        .render(
            envelope=envelope,
            error_message=None,
            connector_id="vault-1.x",
            op_id="vault.composite.lvl_write_run",
        )
    )


@pytest.mark.parametrize("status", list(_ENVELOPES))
def test_the_preview_shows_the_level_in_force_and_the_registered_level(status: str) -> None:
    html = _render({**_ENVELOPES[status], **_LEVELS})

    assert f'data-preview-status="{status}"' in html
    assert "data-preview-level" in html
    assert "Risk level: <span" in html
    assert ">dangerous</span>" in html
    assert "(registered at caution)" in html


@pytest.mark.parametrize("status", list(_ENVELOPES))
def test_the_preview_names_no_registered_level_when_both_levels_are_the_same(
    status: str,
) -> None:
    html = _render({**_ENVELOPES[status], "safety_level": "safe", "registered_level": "safe"})

    assert "data-preview-level" in html
    assert "registered at" not in html


@pytest.mark.parametrize("status", list(_ENVELOPES))
@pytest.mark.parametrize("level", [None, ""], ids=["null", "empty"])
def test_the_preview_shows_no_level_when_the_answer_has_none(status: str, level: Any) -> None:
    html = _render({**_ENVELOPES[status], "safety_level": level, "registered_level": "caution"})

    assert "data-preview-level" not in html
    assert "registered at" not in html


def test_a_form_error_shows_no_level() -> None:
    html = (
        get_templates()
        .env.get_template("operations/_preview.html")
        .render(envelope=None, error_message="Params are not JSON.", connector_id="", op_id="")
    )

    assert "data-preview-level" not in html
