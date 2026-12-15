# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every view of an install import card shows the outer limit.

A platform admin asks with a token for an install import that changes the
outer limit. The card holds the ``limits`` part of the diff. Every view
shows the card as stored: REST get and list, ``meho_approvals_get`` and
``meho_approvals_list``, and the console detail page, bell panel and list.
A card of an import that leaves the limit as it is also reads as stored in
every view.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.policy.apply import POLICY_APPLY_OP_ID
from meho_backplane.settings import get_settings

from ._install_card_readers_helpers import (
    PLATFORM_ADMIN,
    as_reader_fixture,  # noqa: F401
    console_pages,
    console_session,
    mcp_cards,
    reader,
    rest_cards,
)
from ._install_limits_helpers import (
    FILE_P,
    client_fixture,  # noqa: F401
    dispatch_apply,
    embedding_fixture,  # noqa: F401
    pending_requests,
    person,
    post,
    requests,
    setup_ops,
    token,
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)

_DANGEROUS = FILE_P + "limits: {personal_agent_up_to: dangerous}\n"
_CAUTION = FILE_P + "limits: {personal_agent_up_to: caution}\n"
_EDIT = FILE_P.replace("policy: v1\n", "policy: v1\ndescription: an unrelated edit\n")

#: The key of the outer limit. The console page shows it only in the ``limits``
#: part of the card; the page does not show the file text.
_LIMIT_KEY = "personal_agent_up_to"

_READERS = [
    pytest.param(PLATFORM_ADMIN, id="platform-admin"),
    pytest.param(reader(TenantRole.OPERATOR), id="operator"),
]


def _settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")
    get_settings.cache_clear()


async def _ask(client: TestClient, key: Any, content: str) -> tuple[uuid.UUID, dict[str, Any]]:
    """A platform admin asks by token for the install import; the request id and stored card."""
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = post(client, "import", token(key, sub="admin-a"), content, scope="install")
    assert asked.status_code == 202, asked.text
    (request,) = await pending_requests()
    card: dict[str, Any] = request.proposed_effect["preview"]
    return request.id, card


def _views(client: TestClient, request_id: uuid.UUID) -> list[dict[str, Any]]:
    """The card of REST get and list and of the two MCP tools, for the reader set before."""
    (got_status, got), (list_status, listed) = rest_cards(client, request_id)
    _mcp_got, mcp_card, _mcp_listed, mcp_list = mcp_cards(client, request_id)
    assert (got_status, list_status) == (200, 200)
    cards = [got, *(listed or []), mcp_card, *(mcp_list or [])]
    assert len(cards) == 4
    return cards


async def _console(client: TestClient, key: Any, request_id: uuid.UUID) -> dict[str, Any]:
    """The console pages of the request, read by a platform admin who is a person."""
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        await console_session(
            client, key, sub="admin-b", role=TenantRole.TENANT_ADMIN, platform_admin=True
        )
        pages = console_pages(client, request_id)
    client.cookies.clear()
    for name, page in pages.items():
        assert page.status_code == 200, (name, page.text)
        assert POLICY_APPLY_OP_ID in page.text, name
    return pages


async def _limits_asked(
    client: TestClient, embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch, key: Any
) -> tuple[uuid.UUID, dict[str, Any]]:
    _settings(monkeypatch)
    await setup_ops(embedding)
    assert (await dispatch_apply(person("admin-a"), _DANGEROUS)).status == "ok"
    request_id, stored = await _ask(client, key, _CAUTION)
    assert "planned_with_custom_policy" not in stored
    assert stored["diff"]["limits"]["changed"] == [
        {"key": "personal_agent_up_to", "before": "dangerous", "after": "caution"}
    ]
    return request_id, stored


@pytest.mark.asyncio
@pytest.mark.parametrize("who", _READERS)
async def test_every_view_shows_the_limits_part(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    as_reader: Any,
    who: Operator,
) -> None:
    key = make_rsa_keypair("kid-limits-view")
    request_id, stored = await _limits_asked(client, embedding, monkeypatch, key)
    as_reader(who)
    cards = _views(client, request_id)
    pages = await _console(client, key, request_id)

    for card in cards:
        assert card["diff"]["limits"] == stored["diff"]["limits"]
        assert card == stored
    assert _LIMIT_KEY in pages["detail"].text
    for name, page in pages.items():
        assert "planned_with_custom_policy" not in page.text, name
    row = next(found for found in await requests() if found.id == request_id)
    assert row.proposed_effect["preview"] == stored


@pytest.mark.asyncio
async def test_a_card_that_keeps_the_limit_reads_as_stored_in_every_view(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    as_reader: Any,
) -> None:
    _settings(monkeypatch)
    await setup_ops(embedding)
    assert (await dispatch_apply(person("admin-a"), _DANGEROUS)).status == "ok"
    key = make_rsa_keypair("kid-limits-view-edit")
    request_id, stored = await _ask(client, key, _EDIT)
    as_reader(PLATFORM_ADMIN)
    cards = _views(client, request_id)
    pages = await _console(client, key, request_id)

    assert "planned_with_custom_policy" not in stored
    for card in cards:
        assert card == stored
    assert "planned_with_custom_policy" not in pages["detail"].text
