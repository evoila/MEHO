# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval card of an install import, and the run after the click.

* The card of a waiting import of the install's file shows the ``limits``
  part of the plan (added, changed, removed). After the click the stored
  policy holds what the card showed.
* No card records a switch, also not in ``meho_approvals_get`` and
  ``meho_approvals_list``. The run after the click stores the plan.

Every case asks with a token (``POST /api/v1/policy/import?scope=install``)
and approves with a click in the web console
(``POST /ui/approvals/{request_id}/approve``).
"""

from __future__ import annotations

import uuid
from typing import Any, Final
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.connectors.policy.apply import POLICY_APPLY_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import PolicyRevision
from meho_backplane.mcp.tools.approvals import _get_handler, _list_handler
from meho_backplane.settings import get_settings

from ._install_limits_helpers import (
    FILE_P,
    audit_rows,
    client_fixture,  # noqa: F401
    console_approve,
    dispatch_apply,
    embedding_fixture,  # noqa: F401
    pending_requests,
    person,
    post,
    requests,
    setup_ops,
    stored_install,
    token,
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)

_DANGEROUS = "limits: {personal_agent_up_to: dangerous}\n"
_CAUTION = "limits: {personal_agent_up_to: caution}\n"
_EDIT = FILE_P.replace("policy: v1\n", "policy: v1\ndescription: an unrelated edit\n")
#: The ``limits`` section of the plan of :data:`_EDIT` after :data:`_DANGEROUS` is stored.
_REMOVED: Final[dict[str, Any]] = {
    "added": [],
    "changed": [],
    "removed": [{"key": "personal_agent_up_to", "value": "dangerous"}],
}


def _settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")
    get_settings.cache_clear()


async def _stored_limits() -> Any:
    return (await stored_install() or {}).get("limits")


async def _revisions() -> int:
    async with get_sessionmaker()() as session:
        return int((await session.execute(select(func.count(PolicyRevision.id)))).scalar_one())


async def _ask(
    client: TestClient, key: Any, content: str, scope: str = "install"
) -> tuple[uuid.UUID, dict[str, Any]]:
    """A platform admin asks by token; return the request and its card."""
    asked = post(client, "import", token(key, sub="admin-a"), content, scope=scope)
    assert asked.status_code == 202, asked.text
    (request,) = await pending_requests()
    assert str(request.id) == asked.json()["approval_request_id"]
    card = request.proposed_effect["preview"]
    assert card["based_on"] == request.params["based_on"]
    assert card["mistakes"] == []
    return request.id, card


# ---------------------------------------------------------------------------
# The card shows the ``limits`` part that the run stores
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored", "asked", "card_limits", "after"),
    [
        pytest.param(
            None,
            FILE_P + _CAUTION,
            {
                "added": [{"key": "personal_agent_up_to", "value": "caution"}],
                "changed": [],
                "removed": [],
            },
            {"personal_agent_up_to": "caution"},
            id="1-added",
        ),
        pytest.param(
            FILE_P + _DANGEROUS,
            FILE_P + _CAUTION,
            {
                "added": [],
                "changed": [
                    {"key": "personal_agent_up_to", "before": "dangerous", "after": "caution"}
                ],
                "removed": [],
            },
            {"personal_agent_up_to": "caution"},
            id="2-changed",
        ),
        pytest.param(
            FILE_P + _DANGEROUS,
            _EDIT,
            {
                "added": [],
                "changed": [],
                "removed": [{"key": "personal_agent_up_to", "value": "dangerous"}],
            },
            None,
            id="3-removed",
        ),
    ],
)
async def test_the_card_shows_the_limits_part_that_the_run_stores(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    stored: str | None,
    asked: str,
    card_limits: dict[str, Any],
    after: Any,
) -> None:
    _settings(monkeypatch)
    await setup_ops(embedding)
    if stored is not None:
        assert (await dispatch_apply(person("admin-a"), stored)).status == "ok"
    key = make_rsa_keypair("kid-card-limits")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id, card = await _ask(client, key, asked)
        assert card["diff"]["limits"] == card_limits
        clicked = await console_approve(client, key, request_id, sub="admin-b")
    assert clicked.status_code == 200, clicked.text
    assert await pending_requests() == []
    assert await _stored_limits() == after


@pytest.mark.asyncio
async def test_the_card_of_an_edit_shows_the_limits_section(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings(monkeypatch)
    await setup_ops(embedding)
    assert (await dispatch_apply(person("admin-a"), FILE_P + _DANGEROUS)).status == "ok"
    key = make_rsa_keypair("kid-card-off")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        _request_id, card = await _ask(client, key, _EDIT)
    assert card["diff"]["limits"] == _REMOVED
    assert "planned_with_custom_policy" not in card


# ---------------------------------------------------------------------------
# The keys of the card, also as an agent reads it
# ---------------------------------------------------------------------------

_RELEASED_KEYS = {
    "scope",
    "file_sha256",
    "based_on",
    "planned_against_current",
    "mistakes",
    "warnings",
    "no_change",
    "diff",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["tenant", "install"])
async def test_no_card_records_the_switch(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    scope: str,
) -> None:
    _settings(monkeypatch)
    await setup_ops(embedding)
    key = make_rsa_keypair("kid-card-keys")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id, card = await _ask(client, key, FILE_P, scope=scope)

    stored_keys = _RELEASED_KEYS
    if scope == "tenant":
        stored_keys = _RELEASED_KEYS | {"planned_with_install_limits"}
    reader = person("admin-b")
    got = (await _get_handler(reader, {"approval_request_id": str(request_id)}))["proposed_effect"][
        "preview"
    ]
    listed = await _list_handler(reader, {"status": "pending"})
    (in_list,) = [
        item["proposed_effect"]["preview"]
        for item in listed["items"]
        if item["id"] == str(request_id)
    ]
    assert set(card) == stored_keys
    for shown in (got, in_list):
        assert set(shown) == _RELEASED_KEYS


# ---------------------------------------------------------------------------
# The run stores the plan
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_run_stores_the_plan(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings(monkeypatch)
    await setup_ops(embedding)
    assert (await dispatch_apply(person("admin-a"), FILE_P + _DANGEROUS)).status == "ok"
    revisions = await _revisions()

    key = make_rsa_keypair("kid-card-switch")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        request_id, card = await _ask(client, key, _EDIT)
        assert "planned_with_custom_policy" not in card
        assert card["diff"].get("limits") == _REMOVED
        clicked = await console_approve(client, key, request_id, sub="admin-b")
    assert clicked.status_code == 200, clicked.text

    run_rows = [
        row
        for row in await audit_rows("DISPATCH", POLICY_APPLY_OP_ID)
        if row.operator_sub == "admin-b"
    ]
    # Two requests: the import of the set-up, which the admin approved, and the edit.
    assert len(await requests()) == 2
    assert await _stored_limits() is None
    assert [row.status_code for row in run_rows] == [200]
    assert await _revisions() == revisions + 1
    assert (await stored_install() or {}).get("description") == "an unrelated edit"
