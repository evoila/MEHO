# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A policy file import takes no new entry that sets a risk level or "always wait".

The classification part of a policy file is data: no call reads it. So a
new entry with ``risk`` or ``always_wait: true`` would promise something
MEHO does not do, and the import refuses it with one sentence: "use a
raise of the operation's level".

* A new "always wait" entry and a new ``risk`` entry are a mistake of the
  plan, for the install's file and for a tenant's file, and the import of
  such a file stores nothing.
* An entry with only a category or labels is taken.
* An entry that is already stored, with the same match and the same
  values, stays: old data is kept. A changed risk level is new.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import PolicyRevision, TenantPolicy
from meho_backplane.policy.classification import Scope
from meho_backplane.policy.service import PolicyApplyError, apply_policy, build_plan
from meho_backplane.policy.store import NO_NEW_RISK_OR_WAIT
from meho_backplane.policy.validate import new_risk_or_wait_mistakes
from meho_backplane.settings import get_settings

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007332")

_ALWAYS_WAIT = b"policy: v1\nclassifications:\n  - match: {op: 'wait.*'}\n    always_wait: true\n"
_RISK = b"policy: v1\nclassifications:\n  - match: {op: 'risk.*'}\n    risk: dangerous\n"
_CATEGORY = (
    b"policy: v1\n"
    b"taxonomy:\n  categories: [network, other]\n"
    b"classifications:\n  - match: {op: 'net.*'}\n    category: network\n"
    b"    labels: {team: net}\n"
)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _tenant_of(scope: Scope) -> uuid.UUID | None:
    return _TENANT if scope == "tenant" else None


async def _mistakes(scope: Scope, content: bytes) -> list[str]:
    async with get_sessionmaker()() as session:
        plan = await build_plan(session, scope=scope, tenant_id=_tenant_of(scope), content=content)
    return plan.mistakes


async def _store(scope: Scope, document: dict[str, Any]) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=_tenant_of(scope), document=document, set_by_sub="a"))


def test_the_sentence_names_the_way_that_works() -> None:
    assert "use a raise of the operation's level" in NO_NEW_RISK_OR_WAIT


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["install", "tenant"])
@pytest.mark.parametrize("content", [_ALWAYS_WAIT, _RISK], ids=["always_wait", "risk"])
async def test_a_new_entry_that_sets_a_level_or_a_wait_is_a_mistake(
    scope: Scope, content: bytes
) -> None:
    assert f"`classifications[0]`: {NO_NEW_RISK_OR_WAIT}" in await _mistakes(scope, content)


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["install", "tenant"])
@pytest.mark.parametrize("content", [_ALWAYS_WAIT, _RISK], ids=["always_wait", "risk"])
async def test_the_import_of_such_a_file_stores_nothing(scope: Scope, content: bytes) -> None:
    async with get_sessionmaker()() as session:
        plan = await build_plan(session, scope=scope, tenant_id=_tenant_of(scope), content=content)

    with pytest.raises(PolicyApplyError) as refused:
        async with get_sessionmaker()() as session, session.begin():
            await apply_policy(
                session,
                scope=scope,
                tenant_id=_tenant_of(scope),
                content=content,
                expected_sha256=plan.file_sha256,
                based_on=plan.based_on,
                imported_by="policy-importer",
                approved_by="policy-approver",
            )

    assert "use a raise of the operation's level" in str(refused.value)
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(TenantPolicy))).scalars().all() == []
        assert (await session.execute(select(PolicyRevision))).scalars().all() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["install", "tenant"])
async def test_an_entry_with_a_category_and_labels_is_taken(scope: Scope) -> None:
    mistakes = await _mistakes(scope, _CATEGORY)

    assert not [m for m in mistakes if "use a raise" in m], mistakes


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", ["install", "tenant"])
async def test_an_entry_that_is_already_stored_stays(scope: Scope) -> None:
    await _store(
        scope,
        {
            "classifications": [
                {"match": {"op": "wait.*"}, "always_wait": True},
                {"match": {"op": "risk.*"}, "risk": "dangerous"},
            ]
        },
    )

    for content in (_ALWAYS_WAIT, _RISK):
        mistakes = await _mistakes(scope, content)
        assert not [m for m in mistakes if "use a raise" in m], mistakes


@pytest.mark.asyncio
async def test_a_changed_risk_level_of_a_stored_entry_is_new() -> None:
    await _store("tenant", {"classifications": [{"match": {"op": "risk.*"}, "risk": "caution"}]})

    assert f"`classifications[0]`: {NO_NEW_RISK_OR_WAIT}" in await _mistakes("tenant", _RISK)


def test_only_the_new_entries_are_named() -> None:
    stored = {"classifications": [{"match": {"op": "old.*"}, "always_wait": True}]}
    document = {
        "classifications": [
            {"match": {"op": "old.*"}, "always_wait": True},
            {"match": {"op": "plain.*"}, "category": "other"},
            {"match": {"op": "new.*"}, "always_wait": True},
            {"match": {"op": "level.*"}, "risk": "destructive"},
            {"match": {"op": "off.*"}, "always_wait": False},
        ]
    }

    assert new_risk_or_wait_mistakes(document, stored) == [
        f"`classifications[2]`: {NO_NEW_RISK_OR_WAIT}",
        f"`classifications[3]`: {NO_NEW_RISK_OR_WAIT}",
    ]
    assert new_risk_or_wait_mistakes(document, None) == [
        f"`classifications[0]`: {NO_NEW_RISK_OR_WAIT}",
        f"`classifications[2]`: {NO_NEW_RISK_OR_WAIT}",
        f"`classifications[3]`: {NO_NEW_RISK_OR_WAIT}",
    ]
