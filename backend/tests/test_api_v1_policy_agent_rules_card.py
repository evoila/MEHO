# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval card of a tenant import with personal agent rules, and the gate.

* The card in the web console (``GET /ui/approvals/{request_id}``) shows, for
  each role, the operations that start to run at once.
* The card of a tenant import does not record a switch.
* With rules stored, every row of the approval table is the same as with
  no rules stored.
* A file whose only change is an ``approvals.operations`` entry still lists
  the operations that start to run at once.
* A card that lists an operation holds one sentence next to the list: the
  list is worked out with no target, so on a high-risk target a listed call
  can wait for a person. A card that lists none has no such sentence.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.connectors.policy.apply_card import policy_card_as_read, with_short_lists
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import TenantPolicy
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.policy.agent_rules_plan import NO_TARGET_NOTE
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.settings import get_settings
from tests.approval_table import build_rows, register_all_descriptors

from . import _agent_rules_helpers as a
from . import _install_limits_helpers as h
from ._install_limits_helpers import (
    client_fixture,  # noqa: F401
    embedding_fixture,  # noqa: F401
    switch_on_fixture,  # noqa: F401
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_card_in_the_web_console_shows_what_starts_to_run_at_once(
    client: TestClient, embedding: AsyncMock
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    key = make_rsa_keypair("kid-agents-card-ui")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = h.post(client, "import", a.tenant_admin(key), a.FILE_A)
        assert asked.status_code == 202, asked.text
        request_id = asked.json()["approval_request_id"]
        page = await a.console_get(client, key, f"/ui/approvals/{request_id}", sub="reviewer-b")
    assert page.status_code == 200, page.text
    assert "runs_at_once" in page.text
    assert "inslim.vm.restart" in page.text
    assert "tenant_rule:helper" in page.text
    (request,) = await h.pending_requests()
    card = request.proposed_effect["preview"]
    assert "planned_with_custom_policy" not in card
    assert a.inslim(card["diff"]["runs_at_once"]["Admin"]) == ["inslim.vm.restart"]
    assert a.inslim(card["diff"]["runs_at_once"]["Reader"]) == []


async def _answers() -> list[tuple[str, str, str]]:
    """The answer of each fixture call, for a personal agent and for an agent login."""
    out = []
    for kind in (PrincipalKind.USER, PrincipalKind.AGENT):
        operator = h.person("caller", platform_admin=False, web=False, kind=kind)
        operator = operator.model_copy(update={"token_checked": True})
        for op_id in ("inslim.vm.list", "inslim.vm.restart"):
            result = await dispatch(
                operator=operator,
                connector_id="inslim-1.x",
                op_id=op_id,
                target=None,
                params={},
            )
            out.append((kind.value, op_id, result.status))
    return out


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_with_rules_stored_a_personal_agent_runs_what_the_card_listed(
    embedding: AsyncMock,
) -> None:
    """The stored rule lets an Admin's tool run ``caution``; an agent login gets no new answer."""
    await h.setup_ops(embedding)
    before = await _answers()
    assert ("user", "inslim.vm.restart", "awaiting_approval") in before
    await a.set_limit("dangerous")
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), a.FILE_A)).status == "ok"
    assert (await a.stored_tenant() or {})["agents"]
    after = await _answers()
    assert ("user", "inslim.vm.restart", "ok") in after
    assert [row for row in after if row[0] == "agent"] == [
        row for row in before if row[0] == "agent"
    ]


@pytest.mark.asyncio
async def test_with_rules_stored_the_approval_table_is_the_same(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.cross.test_approval_table_snapshot import _use_built_in_settings

    _use_built_in_settings(monkeypatch)
    get_settings.cache_clear()
    clear_typed_op_snapshot()
    rule = {"name": "helper", "caller": "personal_agent", "roles": ["Admin"], "up_to": "dangerous"}
    try:
        without_rules = await build_rows(await register_all_descriptors())
        clear_typed_op_snapshot()
        await h.store_install({"limits": {"personal_agent_up_to": "dangerous"}})
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantPolicy(tenant_id=h.TENANT, document={"agents": [rule]}, set_by_sub="fixture")
            )
        with_rules = await build_rows(await register_all_descriptors())
    finally:
        clear_typed_op_snapshot()
        get_settings.cache_clear()
    assert with_rules
    assert with_rules == without_rules


#: A tenant file with no ``agents`` entry whose ``approvals`` part makes the safe read wait.
_FILE_READ_WAITS = (
    "policy: v1\nclassifications:\n  - {match: {connector: inslim-1.x}, category: network}\n"
    "approvals:\n  operations:\n    - {op_id: inslim.vm.list, approver: Admin}\n"
)
#: The same file without that entry: the safe read runs at once again.
_FILE_READ_RUNS = (
    "policy: v1\nclassifications:\n  - {match: {connector: inslim-1.x}, category: network}\n"
)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_card_names_a_read_that_runs_when_only_an_approval_entry_goes(
    client: TestClient, embedding: AsyncMock
) -> None:
    """Neither file has an ``agents`` entry; only ``approvals.operations`` changes.

    The read waited under the stored file and runs at once under the new
    one, so the card lists it for every role.
    """
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    parsed = parse_policy_file(_FILE_READ_WAITS.encode())
    assert parsed.model is not None, parsed.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(tenant_id=h.TENANT, document=document_of(parsed.model), set_by_sub="x")
        )
    key = make_rsa_keypair("kid-agents-card-approvals-only")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        asked = h.post(client, "import", a.tenant_admin(key), _FILE_READ_RUNS)
    assert asked.status_code == 202, asked.text
    (request,) = await h.pending_requests()
    effect: dict[str, Any] = dict(request.proposed_effect or {})
    runs_at_once = effect["preview"]["diff"]["runs_at_once"]
    for role in ("Reader", "Operator", "Admin"):
        assert a.inslim(runs_at_once[role]) == ["inslim.vm.list"], role


#: The sentence next to the list, word for word as every reader of the card gets it.
_NO_TARGET_SENTENCE = (
    "The list is worked out with no target, so on a high-risk target a listed call "
    "can wait for a person."
)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_the_card_says_next_to_the_list_that_it_is_worked_out_with_no_target(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The plan, the stored card, both forms of the card and the web console hold the sentence."""
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    key = make_rsa_keypair("kid-agents-card-no-target")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        bearer = a.tenant_admin(key)
        planned = h.post(client, "import", bearer, a.FILE_A, preview="true")
        asked = h.post(client, "import", bearer, a.FILE_A)
        assert asked.status_code == 202, asked.text
        request_id = asked.json()["approval_request_id"]
        page = await a.console_get(client, key, f"/ui/approvals/{request_id}", sub="reviewer-b")
    assert NO_TARGET_NOTE == _NO_TARGET_SENTENCE
    diff = planned.json()["diff"]
    assert a.inslim(diff["runs_at_once"]["Admin"]) == ["inslim.vm.restart"]
    assert diff["runs_at_once_note"] == _NO_TARGET_SENTENCE
    (request,) = await h.pending_requests()
    effect: dict[str, Any] = dict(request.proposed_effect or {})
    assert effect["preview"]["diff"]["runs_at_once_note"] == _NO_TARGET_SENTENCE
    assert with_short_lists(effect["preview"])["diff"]["runs_at_once_note"] == _NO_TARGET_SENTENCE
    for whole in (True, False):
        shown = policy_card_as_read(effect, whole)["preview"]["diff"]
        assert shown["runs_at_once_note"] == _NO_TARGET_SENTENCE, whole
    assert page.status_code == 200, page.text
    assert _NO_TARGET_SENTENCE in page.text


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_card_that_lists_no_operation_has_no_sentence_about_the_target(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The file removes the stored rule, so nothing starts to run at once: no sentence."""
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    assert (await a.dispatch_tenant_apply(h.person("admin-a"), a.FILE_A)).status == "ok"
    key = make_rsa_keypair("kid-agents-card-no-sentence")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        planned = h.post(client, "import", a.tenant_admin(key), a.FILE_NO_RULES, preview="true")
    diff = planned.json()["diff"]
    assert [item["entry"]["name"] for item in diff["agents"]["removed"]] == ["helper"]
    assert not any(diff["runs_at_once"].values())
    assert "runs_at_once_note" not in diff
