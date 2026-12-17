# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The Reader check reads the stored facts of an operation at every risk level.

A caller with the Reader role who asks for a change is refused at once. The
check reads the facts of the row the way the level code does
(``attribute_rules.facts_of``):

* a credential that the operation stores or makes (``write`` or ``mint``).
  A typed row declares it in its ``credential`` column. An imported row has
  it in its op class;
* ``changes_rights``.

Both count at every level, also at ``safe``, and also when the row declares
the effect ``read``. A plain read keeps running for a Reader. The rows are
made-up operations of a made-up product.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
    Target,
)
from meho_backplane.operations import dispatch
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.attribute_rules import facts_of
from meho_backplane.operations.role_floors import READER_CHANGE_CODE, asks_for_change
from meho_backplane.policy.stamp import take_rule
from meho_backplane.settings import get_settings

_TENANT = uuid.UUID("77777777-8017-4000-8000-000000000001")
_CONNECTOR = "factbox-1.x"
_LEVELS = ("safe", "caution", "dangerous", "destructive")
_KINDS = ("typed", "ingested")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _reader(kind: PrincipalKind = PrincipalKind.USER) -> Operator:
    agent = kind is PrincipalKind.AGENT
    return Operator(
        sub="agent:reader-tool" if agent else "reader-1",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=kind,
        client_id="agent:reader-tool" if agent else None,
        token_checked=True,
    )


def _row(
    source_kind: str,
    *,
    level: str = "safe",
    credential: str = "none",
    changes_rights: bool = False,
) -> EndpointDescriptor:
    """A row that declares the effect ``read``, with the given credential kind.

    A typed row keeps the kind in its ``credential`` column. An imported row
    keeps it in its op class, and its column says ``none``.
    """
    imported = source_kind == "ingested"
    in_class = imported and credential != "none"
    return EndpointDescriptor(
        tenant_id=_TENANT if imported else None,
        product="factbox",
        version="1.x",
        impl_id="factbox",
        op_id="GET:/v1/boxes/{id}/lease" if imported else "factbox.lease.peek",
        source_kind=source_kind,
        method="GET" if imported else None,
        path="/v1/boxes/{id}/lease" if imported else None,
        op_class=f"credential_{credential}" if in_class else None,
        safety_level=level,
        requires_approval=False,
        parameter_schema={},
        effect="read",
        changes_rights=changes_rights,
        credential="none" if imported else credential,
        caller_address=False,
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
    )


async def _gate(descriptor: EndpointDescriptor) -> tuple[PermissionVerdict, str | None]:
    """The verdict of the policy gate for a Reader, and the rule that decided."""
    verdict, reason = await policy_gate(
        operator=_reader(),
        descriptor=descriptor,
        target=None,
        connector_id=_CONNECTOR,
        params={},
        decide_only=True,
    )
    kept = take_rule()
    rule = None if kept is None else f"{kept.source}:{kept.rule_id}"
    if verdict is PermissionVerdict.DENY:
        assert reason is not None and reason.startswith(f"{READER_CHANGE_CODE}:"), reason
    return verdict, rule


@pytest.mark.asyncio
@pytest.mark.parametrize("credential", ["mint", "write"])
@pytest.mark.parametrize("level", _LEVELS)
@pytest.mark.parametrize("source_kind", _KINDS)
async def test_a_reader_is_refused_an_operation_that_makes_or_stores_a_credential(
    source_kind: str, level: str, credential: str
) -> None:
    """At every level, also when the row declares the effect ``read``."""
    descriptor = _row(source_kind, level=level, credential=credential)

    assert await asks_for_change(_TENANT, descriptor, {}) is True
    assert await _gate(descriptor) == (PermissionVerdict.DENY, "gate:reader_change")


@pytest.mark.asyncio
@pytest.mark.parametrize("credential", ["mint", "write"])
@pytest.mark.parametrize("level", _LEVELS)
async def test_an_imported_credential_class_counts_when_the_column_is_empty(
    level: str, credential: str
) -> None:
    """The op class of an imported row gives its credential kind, with or without the column."""
    descriptor = _row("ingested", level=level, credential=credential)
    descriptor.credential = None

    assert await asks_for_change(_TENANT, descriptor, {}) is True
    assert await _gate(descriptor) == (PermissionVerdict.DENY, "gate:reader_change")


@pytest.mark.asyncio
@pytest.mark.parametrize("column", ["mint", "write"])
async def test_the_credential_column_of_an_imported_row_does_not_count(column: str) -> None:
    """An imported read with no credential class runs for a Reader, whatever its column says."""
    descriptor = _row("ingested")
    descriptor.credential = column

    assert facts_of(descriptor).credential == "none"
    assert await asks_for_change(_TENANT, descriptor, {}) is False
    assert await _gate(descriptor) == (PermissionVerdict.AUTO_EXECUTE, "model:safe_runs")


@pytest.mark.asyncio
@pytest.mark.parametrize("level", _LEVELS)
@pytest.mark.parametrize("source_kind", _KINDS)
async def test_a_reader_is_refused_an_operation_that_changes_rights(
    source_kind: str, level: str
) -> None:
    """``changes_rights`` counts at every level, also at ``safe``."""
    descriptor = _row(source_kind, level=level, changes_rights=True)

    assert await asks_for_change(_TENANT, descriptor, {}) is True
    assert await _gate(descriptor) == (PermissionVerdict.DENY, "gate:reader_change")


@pytest.mark.asyncio
@pytest.mark.parametrize("credential", ["none", "read", "use"])
@pytest.mark.parametrize("source_kind", _KINDS)
async def test_a_plain_read_keeps_running_for_a_reader(source_kind: str, credential: str) -> None:
    """A ``safe`` read that changes no rights and stores or makes no credential is no change.

    A credential that is only read or used is no change either: the call
    then gets the answer of its level, not the Reader refusal.
    """
    descriptor = _row(source_kind, credential=credential)

    assert await asks_for_change(_TENANT, descriptor, {}) is False
    verdict, rule = await _gate(descriptor)
    assert verdict is not PermissionVerdict.DENY, rule
    assert rule is not None and rule.startswith("model:"), rule
    if credential == "none":
        assert (verdict, rule) == (PermissionVerdict.AUTO_EXECUTE, "model:safe_runs")


@pytest.mark.asyncio
@pytest.mark.parametrize("source_kind", _KINDS)
async def test_a_declared_read_above_safe_gets_the_answer_of_its_level(source_kind: str) -> None:
    """A read at ``dangerous`` with no such fact waits for a person; it is not refused."""
    descriptor = _row(source_kind, level="dangerous")

    assert await asks_for_change(_TENANT, descriptor, {}) is False
    assert await _gate(descriptor) == (
        PermissionVerdict.NEEDS_APPROVAL,
        "model:waits_for_person",
    )


async def _seed_target() -> Target:
    async with get_sessionmaker()() as session, session.begin():
        target = Target(
            tenant_id=_TENANT,
            name="factbox-source",
            aliases=[],
            product="factbox",
            host="factbox.example.invalid",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={},
            notes="seeded by test_reader_stored_facts",
        )
        session.add(target)
    return target


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.USER, PrincipalKind.AGENT], ids=["reader", "agent"])
@pytest.mark.parametrize(
    ("source_kind", "level", "credential", "changes_rights"),
    [
        ("ingested", "dangerous", "mint", False),
        ("ingested", "safe", "none", True),
        ("typed", "safe", "write", False),
        ("typed", "safe", "none", True),
    ],
)
async def test_the_refused_call_stores_no_approval_request_and_runs_nothing(
    source_kind: str, level: str, credential: str, changes_rights: bool, kind: PrincipalKind
) -> None:
    """The whole call path: the answer is ``denied``, and the audit row names the Reader rule."""
    descriptor = _row(
        source_kind, level=level, credential=credential, changes_rights=changes_rights
    )
    op_id = descriptor.op_id
    async with get_sessionmaker()() as session, session.begin():
        session.add(descriptor)

    result = await dispatch(
        operator=_reader(kind),
        connector_id=_CONNECTOR,
        op_id=op_id,
        target=await _seed_target(),
        params={},
    )

    assert result.status == "denied", result
    async with get_sessionmaker()() as session:
        waiting = await session.scalar(select(func.count()).select_from(ApprovalRequest))
        rules = (
            await session.scalars(select(AuditLog.policy_rule).where(AuditLog.path == op_id))
        ).all()
    assert waiting == 0
    assert rules == ["gate:reader_change"]
