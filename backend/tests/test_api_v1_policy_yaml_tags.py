# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A tagged value YAML cannot build, through ``/api/v1/policy``.

``!!bool maybe``, ``!!timestamp abc`` and ``!!int abc`` make the YAML library
raise while it builds the value. Validate, preview and import answer such a
file like any other mistake: one sentence with the line, the same status
codes as a date that is no real date.
The answer never repeats the value, and nothing is stored or waits.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, PolicyRevision, TenantPolicy
from meho_backplane.policy.risk_levels import RISK_LEVELS_NOT_IN_THIS_VERSION

from . import _install_limits_helpers as h
from ._install_limits_helpers import (
    client_fixture,  # noqa: F401
    embedding_fixture,  # noqa: F401
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)

_KEYPAIR = make_rsa_keypair("kid-policy-yaml-tags")

#: The bad value on line 2 (a top-level text) and on line 5 (inside an item).
_FILES = {
    "top": ("policy: v1\ndescription: {value}\n", 2),
    "item": (
        "policy: v1\nclassifications:\n- match: {{connector: inslim}}\n"
        "  category: compute\n  labels: [{value}]\n",
        5,
    ),
}


async def _stored() -> list[Any]:
    async with get_sessionmaker()() as session:
        return [
            *(await session.execute(select(TenantPolicy))).scalars().all(),
            *(await session.execute(select(PolicyRevision))).scalars().all(),
            *(await session.execute(select(ApprovalRequest))).scalars().all(),
        ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("value", "yaml_type"),
    [("!!bool maybe", "bool"), ("!!timestamp abc", "timestamp"), ("!!int abc", "int")],
    ids=["bool", "timestamp", "int"],
)
@pytest.mark.parametrize("where", sorted(_FILES))
async def test_a_tagged_value_yaml_cannot_build_is_refused_with_its_line(
    client: TestClient, embedding: AsyncMock, value: str, yaml_type: str, where: str
) -> None:
    await h.setup_ops(embedding)
    template, line = _FILES[where]
    content = template.format(value=value)
    assert value in content.splitlines()[line - 1]
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(_KEYPAIR))
        bearer = h.token(_KEYPAIR)
        checked = h.post(client, "validate", bearer, content)
        preview = h.post(client, "import", bearer, content, preview="true")
        asked = h.post(client, "import", bearer, content)
    expected = [
        f"Line {line}: the value cannot be read as `!!{yaml_type}`; fix the value or drop the tag."
    ]
    assert checked.status_code == 200, checked.text
    assert checked.json()["mistakes"] == expected, checked.text
    assert preview.status_code == 200, preview.text
    assert preview.json()["mistakes"] == expected, preview.text
    assert asked.status_code == 422, asked.text
    assert asked.json()["mistakes"] == expected, asked.text
    bad_text = value.split()[-1]
    for answer in (checked, preview, asked):
        assert bad_text not in answer.text
    assert await _stored() == []


def _ask(client: TestClient, content: str) -> list[Any]:
    """Validate, preview and import *content* as a tenant admin."""
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(_KEYPAIR))
        bearer = h.token(_KEYPAIR)
        return [
            h.post(client, "validate", bearer, content),
            h.post(client, "import", bearer, content, preview="true"),
            h.post(client, "import", bearer, content),
        ]


async def _assert_refused(answers: list[Any], expected: list[str], hidden: str | None) -> None:
    """200, 200 and 422, each with *expected*; nothing stored and *hidden* never shown."""
    checked, preview, asked = answers
    assert checked.status_code == 200, checked.text
    assert preview.status_code == 200, preview.text
    assert asked.status_code == 422, asked.text
    for answer in answers:
        assert answer.json()["mistakes"] == expected, answer.text
        if hidden is not None:
            assert hidden not in answer.text
    assert await _stored() == []


_LONG = "9" * 5000
_UNTAGGED = "the value cannot be read; fix the value or put it in quotes."


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("merge", "line"),
    [
        ("<<: !!bool {risk_levels: []}", 2),
        ("<<: !!int {risk_levels: []}", 2),
        ("<<: !!seq {risk_levels: []}", 2),
        ("<<: [!!bool {risk_levels: []}]", 2),
        ("description: x\n<<: !!str {risk_levels: []}", 3),
    ],
    ids=["bool", "int", "seq", "in-a-list", "str-on-line-3"],
)
async def test_a_tagged_merge_value_that_brings_in_risk_levels_is_a_mistake(
    client: TestClient, embedding: AsyncMock, merge: str, line: int
) -> None:
    await h.setup_ops(embedding)
    content = f"policy: v1\n{merge}\n"
    assert content.splitlines()[line - 1].startswith("<<:")
    expected = [
        f"Line {line}: `risk_levels` comes in through a merge key (`<<`). "
        f"{RISK_LEVELS_NOT_IN_THIS_VERSION}"
    ]
    await _assert_refused(_ask(client, content), expected, None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content", "line", "hidden"),
    [
        ("policy: v1\ndescription: 0b_\n", 2, "0b_"),
        ("policy: v1\ndescription: 0x_\n", 2, "0x_"),
        ("policy: v1\ndescription: -0b_\n", 2, "0b_"),
        (f"policy: v1\ndescription: {_LONG}\n", 2, _LONG[:20]),
        (_FILES["item"][0].format(value="0b_"), 5, "0b_"),
        (_FILES["item"][0].format(value=_LONG), 5, _LONG[:20]),
        (
            "policy: v1\nclassifications:\n- match: {connector: inslim}\n"
            "  category: compute\n  labels:\n  - a\n  - 0b_\n",
            7,
            "0b_",
        ),
        (
            "policy: v1\nclassifications:\n- match: {connector: inslim}\n"
            f"  category: compute\n  labels:\n  - a\n  - {_LONG}\n",
            7,
            _LONG[:20],
        ),
        ("policy: v1\n0b_: x\n", 2, "0b_"),
        ("policy: v1\nrisk_levels:\n- rule: x\n  reason: 0b_\n", 4, "0b_"),
        (f"policy: v1\nrisk_levels:\n- rule: x\n  reason: {_LONG}\n", 4, _LONG[:20]),
        ("policy: v1\n<<: {description: 0b_}\n", 2, "0b_"),
        (f"policy: v1\n<<: {{description: {_LONG}}}\n", 2, _LONG[:20]),
        ("policy: v1\n._: x\n0b_: y\n", 3, "0b_"),
    ],
    ids=[
        "binary",
        "hex",
        "negative-binary",
        "long-number",
        "item",
        "item-long",
        "block-list",
        "block-list-long",
        "key",
        "risk-levels",
        "risk-levels-long",
        "merge",
        "merge-long",
        "two-keys",
    ],
)
async def test_an_untagged_value_yaml_cannot_build_names_no_tag(
    client: TestClient, embedding: AsyncMock, content: str, line: int, hidden: str
) -> None:
    await h.setup_ops(embedding)
    expected = [f"Line {line}: {_UNTAGGED}"]
    await _assert_refused(_ask(client, content), expected, hidden)


def _tagged(line: int, yaml_type: str) -> str:
    return (
        f"Line {line}: the value cannot be read as `!!{yaml_type}`; fix the value or drop the tag."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("policy: v1\n!!bool maybe: x\n!!bool nope: y\n", [_tagged(2, "bool"), _tagged(3, "bool")]),
        ("policy: v1\n!!bool maybe: x\n~: y\n", [_tagged(2, "bool")]),
        (
            "policy: v1\nclassifications:\n- match: {connector: inslim}\n"
            "  category: compute\n  labels: [a]\n  !!int abc: 1\n  !!int def: 2\n",
            [_tagged(6, "int"), _tagged(7, "int")],
        ),
        ("policy: v1\n!!bool maybe: x\n", [_tagged(2, "bool")]),
        (
            "policy: v1\n!!bool maybe: x\ndescription: a\ndescription: b\n",
            ["Line 4: the key `description` appears twice in the same block.", _tagged(2, "bool")],
        ),
    ],
    ids=["two-bad-keys", "bad-key-and-null-key", "two-bad-keys-in-an-item", "one", "real-repeat"],
)
async def test_a_key_yaml_cannot_build_is_never_a_repeated_key(
    client: TestClient, embedding: AsyncMock, content: str, expected: list[str]
) -> None:
    await h.setup_ops(embedding)
    await _assert_refused(_ask(client, content), expected, None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("value", "yaml_type"),
    [("!!bool [true]", "bool"), ("!!str {a: 1}", "str"), ("!!seq abc", "seq")],
    ids=["bool-on-a-list", "str-on-a-mapping", "seq-on-text"],
)
async def test_a_known_tag_on_the_wrong_kind_of_value_names_the_tag(
    client: TestClient, embedding: AsyncMock, value: str, yaml_type: str
) -> None:
    await h.setup_ops(embedding)
    content = f"policy: v1\ndescription: {value}\n"
    await _assert_refused(_ask(client, content), [_tagged(2, yaml_type)], None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("merges", "line"),
    [
        ("<<: {risk_levels: []}\n<<: {!!null risk_levels: []}", 2),
        ("<<: {risk_levels: []}\n<<: {!!str risk_levels: []}", 3),
        ("<<: {risk_levels: []}\n<<: {'risk_levels': []}", 3),
    ],
    ids=["null-key-on-line-3", "str-key-on-line-3", "quoted-key-on-line-3"],
)
async def test_only_a_text_key_brings_in_risk_levels_through_a_merge(
    client: TestClient, embedding: AsyncMock, merges: str, line: int
) -> None:
    await h.setup_ops(embedding)
    content = f"policy: v1\n{merges}\n"
    expected = (
        f"Line {line}: `risk_levels` comes in through a merge key (`<<`). "
        f"{RISK_LEVELS_NOT_IN_THIS_VERSION}"
    )
    answers = _ask(client, content)
    assert [a.status_code for a in answers] == [200, 200, 422], answers[-1].text
    for answer in answers:
        mistakes = answer.json()["mistakes"]
        assert expected in mistakes, answer.text
        assert [m for m in mistakes if "merge key" in m] == [expected]
    assert await _stored() == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("value", "line"),
    [("!!map\n  <<: 5", 3), ("!!map\n  ? [a]\n  : b", 3)],
    ids=["bad-merge-inside", "list-key-inside"],
)
async def test_a_mistake_inside_a_tagged_value_names_its_own_line_not_the_tag(
    client: TestClient, embedding: AsyncMock, value: str, line: int
) -> None:
    await h.setup_ops(embedding)
    content = f"policy: v1\ndescription: {value}\n"
    await _assert_refused(
        _ask(client, content), [f"The file is not valid YAML on line {line}."], None
    )
