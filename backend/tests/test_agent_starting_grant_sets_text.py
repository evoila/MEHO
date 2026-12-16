# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The text of the three starting grant sets says what each set does.

The same text is in the ``set`` field of the REST schema and in the
``starting_grants`` input of the admin MCP tools.
"""

from __future__ import annotations

from meho_backplane.agents.grant_sets import (
    STARTING_GRANT_SETS_TEXT,
    STARTING_GRANTS_JSON_SCHEMA,
    StartingGrants,
)

_TEXT = (
    "'none': MEHO writes no grant. An agent with no grant runs nothing until "
    "an admin adds one. "
    "'read-everything': one grant for every operation on every target. Safe "
    "calls run at once by default. The policy decides if caution and "
    "dangerous calls wait; with the default policy they wait for a person. "
    "Destructive calls always wait. "
    "'read-targets': one such grant for each target in 'targets'; it covers "
    "only that target. "
    "A pick adds grants and never takes one away: to narrow an agent that "
    "already has a wider grant, revoke that grant (meho agent grant revoke)."
)


def test_the_set_text_is_pinned() -> None:
    assert STARTING_GRANT_SETS_TEXT == _TEXT


def test_the_rest_schema_uses_the_text() -> None:
    schema = StartingGrants.model_json_schema()
    assert schema["properties"]["set"]["description"] == _TEXT


def test_the_mcp_schema_uses_the_text() -> None:
    description = STARTING_GRANTS_JSON_SCHEMA["description"]
    assert isinstance(description, str)
    assert description.endswith(_TEXT)
