# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approver of a run approval sees which listed calls still wait for a person.

Two kinds of entry pass the check of a request although a run approval does
not cover their calls. Show and approve name each in ``entries_that_wait``:

* an operation that the policy file names under ``approvals.operations``
  (also when a stored part cannot be read: MEHO acts as if it named it);
* an operation with a check by the values of each call, for example a
  Keycloak write in a protected realm.

The call itself still waits under the approved run approval: the note only
says what the policy gate does.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
import structlog

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict, TenantPolicy
from meho_backplane.operations.run_approval_notes import wait_notes
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import RunApprovalService
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests.test_run_approval_credential_reads import (
    _RUN,
    _TENANT,
    _a_covered_write,
    _approved_before_upgrade,
    _gate,
    _operator,
    _register_all,
)

_OTHER_TENANT = uuid.uuid4()
_KEYCLOAK_WRITE = "keycloak.group.create"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    structlog.contextvars.clear_contextvars()
    yield
    structlog.contextvars.clear_contextvars()
    get_settings.cache_clear()


async def _store_policy(tenant_id: uuid.UUID, document: dict[str, object]) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="fixture"))


def _names(op_id: str) -> dict[str, object]:
    """A tenant policy that names *op_id* under ``approvals.operations``."""
    return {"approvals": {"operations": [{"op_id": op_id, "approver": "Admin"}]}}


def _entry(row: EndpointDescriptor) -> RunApprovalEntry:
    return RunApprovalEntry(connector_id=connector_id_of(row), op_id=row.op_id)


@pytest.mark.asyncio
async def test_show_and_approve_name_an_operation_the_policy_file_names() -> None:
    rows = await _register_all()
    write = _a_covered_write(rows)
    await _store_policy(_TENANT, _names(write.op_id))
    service = RunApprovalService()

    asked = await service.request(
        _operator(),
        RunApprovalCreate(work_ref=_RUN, entries=[_entry(write)], reason="one write"),
    )

    expected = (
        f"op {write.op_id!r} is named in the policy file under approvals.operations. A run "
        "approval does not cover it: each call waits for a person"
    )
    assert [(n.entry, n.op_id, n.reason) for n in asked.entries_that_wait or []] == [
        (0, write.op_id, expected)
    ]
    shown = await service.get(_TENANT, asked.id)
    assert shown.entries_that_wait == asked.entries_that_wait
    approver = _operator("person-approver", approver=True, self_approver=True)
    approved = await service.approve(approver, asked.id)
    # The note adds words only: the request is made and the approve goes through.
    assert asked.status == "pending"
    assert approved.status == "approved"
    assert approved.entries_that_wait == asked.entries_that_wait


@pytest.mark.asyncio
async def test_the_call_still_waits_under_the_approved_run_approval() -> None:
    """The note says what the gate does: the call waits for a person."""
    rows = await _register_all()
    write = _a_covered_write(rows)
    await _approved_before_upgrade([write])

    verdict, _ = await _gate(write, _RUN)
    assert verdict is PermissionVerdict.AUTO_EXECUTE, (
        "without the policy entry the run approval covers it"
    )

    await _store_policy(_TENANT, _names(write.op_id))
    verdict, reason = await _gate(write, _RUN)
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert "model:operation_waits" in reason


@pytest.mark.asyncio
async def test_a_policy_part_that_cannot_be_read_counts_as_naming_the_operation() -> None:
    rows = await _register_all()
    write = _a_covered_write(rows)
    await _store_policy(_TENANT, {"approvals": {"levels": {"dangerous": 42}}})

    (note,) = await wait_notes(_TENANT, [_entry(write)])

    assert note.reason.startswith(f"op {write.op_id!r}: the stored policy of this tenant cannot")
    assert note.reason.endswith("each call waits for a person")


@pytest.mark.asyncio
async def test_a_keycloak_write_names_the_calls_its_check_refuses() -> None:
    rows = await _register_all()
    keycloak = next(row for row in rows if row.op_id == _KEYCLOAK_WRITE)

    (note,) = await wait_notes(_TENANT, [_entry(keycloak)])

    assert note.op_id == _KEYCLOAK_WRITE
    assert note.reason == (
        f"op {_KEYCLOAK_WRITE!r} checks the values of each call, for example a Keycloak write "
        "in a protected realm. A run approval does not cover a call that this check refuses: "
        "such a call waits for a person"
    )


@pytest.mark.asyncio
async def test_a_plain_covered_write_gets_no_note() -> None:
    rows = await _register_all()
    assert await wait_notes(_TENANT, [_entry(_a_covered_write(rows))]) == []
    assert await wait_notes(_TENANT, []) == []


@pytest.mark.asyncio
async def test_the_policy_of_another_tenant_adds_no_note() -> None:
    """A second tenant names the operation; the first tenant's list stays without a note."""
    rows = await _register_all()
    write = _a_covered_write(rows)
    await _store_policy(_OTHER_TENANT, _names(write.op_id))

    assert await wait_notes(_TENANT, [_entry(write)]) == []
    (note,) = await wait_notes(_OTHER_TENANT, [_entry(write)])
    assert "approvals.operations" in note.reason
