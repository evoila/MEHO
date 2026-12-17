# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A person-only approval card keeps its ``blast_radius`` block from an agent session.

The dispatcher copies the card's ``blast_radius`` block (what else the call
touches) to the top of the stored request. With a card's switch off,
``meho_approvals_get`` and ``meho_approvals_list`` give an agent session no
part of the card a connector made, so that copy stays out too. With the
switch on, the agent session gets the whole card. A person in the web
console always reads the whole card.

The op and every value here are made up.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest

from meho_backplane.api.v1.approvals import _view
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools.approvals import _get_handler, _list_handler
from meho_backplane.operations import _preview
from meho_backplane.operations._preview import BLAST_RADIUS_KEY, proposed_effect_for_agent
from tests.test_ui_approvals import (
    _REVIEWER_SUB,
    _TENANT_A,
    _TENANT_B,
    _bff_env,  # noqa: F401 -- autouse fixture: pins the BFF env for these tests
    _operator,
    _seed_request,
    _seed_tenant,
)

_OP_ID = "example.widget.delete"
_CONNECTOR_ID = "example-1.x"
_PARAMS = {"name": "widget-1"}
_BLOCK = {
    "object": {"kind": "widget", "name": "widget-1"},
    "children": [{"kind": "part", "name": "part-from-managed-system"}],
    "irreversibility": "irreversible",
}


def _stored() -> dict[str, Any]:
    """The request as the dispatcher stores it: the block in the preview and at the top."""
    return {
        "op_id": _OP_ID,
        "connector_id": _CONNECTOR_ID,
        "safety_level": "destructive",
        "preview_populated": True,
        "preview": {"action": "delete", BLAST_RADIUS_KEY: _BLOCK},
        BLAST_RADIUS_KEY: _BLOCK,
    }


@pytest.fixture(autouse=True)
def _tenants() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")


def _card_switch(monkeypatch: pytest.MonkeyPatch, *, on: bool) -> None:
    monkeypatch.setitem(_preview._PREVIEW_BUILDER_SWITCHES, _OP_ID, lambda: on)


def _park(tenant_id: uuid.UUID = _TENANT_A) -> uuid.UUID:
    rid = _seed_request(
        tenant_id=tenant_id, op_id=_OP_ID, connector_id=_CONNECTOR_ID, proposed_effect=_stored()
    )

    async def _store_params() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, rid)
            assert row is not None
            row.params = dict(_PARAMS)

    asyncio.run(_store_params())
    return rid


def _mcp_effects(rid: uuid.UUID) -> list[dict[str, Any]]:
    """``proposed_effect`` of *rid* from ``meho_approvals_get`` and ``meho_approvals_list``."""
    reader = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    got = asyncio.run(_get_handler(reader, {"approval_request_id": str(rid)}))
    listed = asyncio.run(_list_handler(reader, {"status": "pending"}))
    by_id = {item["id"]: item["proposed_effect"] for item in listed["items"]}
    return [got["proposed_effect"], by_id[str(rid)]]


def _console_effect(rid: uuid.UUID) -> dict[str, Any]:
    async def _load() -> ApprovalRequest:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, rid)
            assert row is not None
            return row

    person = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    return dict(_view(asyncio.run(_load()), operator=person).proposed_effect or {})


def test_switch_off_both_reads_give_the_agent_no_blast_radius(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _card_switch(monkeypatch, on=False)
    rid = _park()

    for effect in _mcp_effects(rid):
        assert BLAST_RADIUS_KEY not in effect
        assert "preview" not in effect
        assert "part-from-managed-system" not in repr(effect)
        assert effect["params_echo"] == _PARAMS


def test_switch_on_both_reads_give_the_agent_the_whole_card(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _card_switch(monkeypatch, on=True)
    rid = _park()

    for effect in _mcp_effects(rid):
        assert effect[BLAST_RADIUS_KEY] == _BLOCK
        assert effect["preview"][BLAST_RADIUS_KEY] == _BLOCK


@pytest.mark.parametrize("on", [False, True], ids=["switch-off", "switch-on"])
def test_a_person_in_the_console_reads_the_whole_card(
    on: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    _card_switch(monkeypatch, on=on)
    rid = _park()

    effect = _console_effect(rid)

    assert effect[BLAST_RADIUS_KEY] == _BLOCK
    assert effect["preview"][BLAST_RADIUS_KEY] == _BLOCK


def test_a_card_with_no_switch_keeps_its_blast_radius_for_the_agent() -> None:
    effect = proposed_effect_for_agent(
        _OP_ID, _stored(), params=_PARAMS, connector_id=_CONNECTOR_ID, tenant=None
    )

    assert effect == _stored()


def test_person_only_blast_radius_key_also_hides_the_top_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keys = frozenset({BLAST_RADIUS_KEY})
    monkeypatch.setitem(_preview._PERSON_ONLY_PREVIEW_KEYS, _OP_ID, (lambda: False, keys))

    effect = proposed_effect_for_agent(
        _OP_ID, _stored(), params=_PARAMS, connector_id=_CONNECTOR_ID, tenant=None
    )

    assert effect is not None
    assert BLAST_RADIUS_KEY not in effect
    assert effect["preview"] == {"action": "delete"}


def test_person_only_keys_switched_on_keep_the_top_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keys = frozenset({BLAST_RADIUS_KEY})
    monkeypatch.setitem(_preview._PERSON_ONLY_PREVIEW_KEYS, _OP_ID, (lambda: True, keys))

    effect = proposed_effect_for_agent(
        _OP_ID, _stored(), params=_PARAMS, connector_id=_CONNECTOR_ID, tenant=None
    )

    assert effect == _stored()


@pytest.mark.parametrize(
    "stored",
    [
        None,
        {},
        {"op_id": _OP_ID, BLAST_RADIUS_KEY: None},
        {"op_id": _OP_ID, BLAST_RADIUS_KEY: "not-a-block", "preview_unavailable": True},
    ],
    ids=["none", "empty", "null-block", "wrong-type-block"],
)
def test_switch_off_edge_cards_show_no_builder_part(
    stored: dict[str, Any] | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _card_switch(monkeypatch, on=False)

    effect = proposed_effect_for_agent(
        _OP_ID, stored, params=_PARAMS, connector_id=_CONNECTOR_ID, tenant=None
    )

    if stored is None:
        assert effect is None
    elif "preview_unavailable" in stored:
        assert effect is not None
        assert BLAST_RADIUS_KEY not in effect
        assert "preview_unavailable" not in effect
    else:
        # No builder part to hide: the card comes back as stored.
        assert effect == stored


def test_second_tenant_reads_none_of_the_card(monkeypatch: pytest.MonkeyPatch) -> None:
    _card_switch(monkeypatch, on=True)
    rid = _park(_TENANT_A)
    other = _operator(tenant_id=_TENANT_B, sub=_REVIEWER_SUB)

    with pytest.raises(McpInvalidParamsError, match="approval_request_not_found"):
        asyncio.run(_get_handler(other, {"approval_request_id": str(rid)}))
    listed = asyncio.run(_list_handler(other, {"status": "pending"}))
    assert str(rid) not in {item["id"] for item in listed["items"]}
    assert "part-from-managed-system" not in repr(listed)
