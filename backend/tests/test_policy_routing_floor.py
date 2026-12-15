# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The install's approver routing sets no floor for a tenant.

MEHO stores the ``routing`` section of a policy file as data. No check
reads the install's routing as a floor:

* The import of a tenant's file accepts an entry wider than the install's.
* The import of the install's file lists no tenant in a routing floor.
* At the click, the one approve rule decides. ``meho policy explain
  --request`` names the same people.
"""

from __future__ import annotations

from typing import Any

import pytest

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.policy.explain import explain_request
from meho_backplane.policy.service import build_plan
from meho_backplane.policy.validate import check_document
from tests.test_api_v1_approvals_fresh_sign_in import (
    _TENANT_A,
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
)
from tests.test_approval_group_rules import _OTHER, _person
from tests.test_policy_routing import (
    _NETWORK_ONLY_ADMINS,
    _approve,
    _load,
    _park,
    _store_policy,
)

_ALL_APPROVING = ["Operators", "Admins"]


def _tenant_file(*routes: dict[str, Any]) -> dict[str, Any]:
    return {"classifications": [], "routing": list(routes)}


def _import_mistakes(*routes: dict[str, Any]) -> list[str]:
    return check_document(
        _tenant_file(*routes), scope="tenant", install_document=_NETWORK_ONLY_ADMINS, ops=[]
    )


def test_the_import_does_not_check_the_install_routing_as_a_floor() -> None:
    wider = {"match": {"category": "network"}, "approvers": _ALL_APPROVING}

    assert _import_mistakes(wider) == []


@pytest.mark.asyncio
async def test_the_click_does_not_check_the_install_routing() -> None:
    await _store_policy(_NETWORK_ONLY_ADMINS)
    request_id = await _park("caution")
    row = await _load(request_id)

    assert row.approver_category is None
    assert row.approver_install_category is None
    assert (await _approve(request_id, _person(_OTHER))).status == "approved"


@pytest.mark.asyncio
async def test_an_install_routing_entry_changes_no_request() -> None:
    """The request stores no group kinds; explain and the click use the one approve rule."""
    await _store_policy(
        {
            "classifications": [],
            "routing": [{"match": {"risk": "caution"}, "approvers": ["Admins"]}],
        }
    )
    request_id = await _park("caution")

    row = await _load(request_id)
    assert row.approver_roles is None
    explained = await explain_request(tenant_id=_TENANT_A, request_id=request_id)
    assert explained.request is not None
    assert "Operator" in explained.request.approvers.roles
    assert (await _approve(request_id, _person(_OTHER))).status == "approved"


_NEW_INSTALL_FILE = b"policy: v1\nrouting:\n  - {match: {category: network}, approvers: [Admins]}\n"


@pytest.mark.asyncio
async def test_the_install_diff_has_no_routing_floor() -> None:
    await _store_policy(_NETWORK_ONLY_ADMINS)
    await _store_policy(_tenant_file(*_NETWORK_ONLY_ADMINS["routing"]), tenant_id=_TENANT_A)

    async with get_sessionmaker()() as session:
        plan = await build_plan(session, scope="install", tenant_id=None, content=_NEW_INSTALL_FILE)

    assert plan.diff is not None
    assert "routing_floor" not in plan.diff
