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


async def _store_policy(tenant_id: uuid.UUID | None, document: dict[str, object]) -> None:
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


@pytest.mark.asyncio
async def test_an_unreadable_policy_of_another_tenant_adds_no_note() -> None:
    """Only the second tenant's own list says its part cannot be read."""
    rows = await _register_all()
    write = _a_covered_write(rows)
    await _store_policy(_OTHER_TENANT, {"approvals": {"levels": {"dangerous": 42}}})

    assert await wait_notes(_TENANT, [_entry(write)]) == []
    (note,) = await wait_notes(_OTHER_TENANT, [_entry(write)])
    assert note.reason.startswith(f"op {write.op_id!r}: the stored policy of this tenant cannot")


# A read that hides its values unless the call asks for them gets a note about
# those calls only. A policy rule makes every call wait, so its note wins.
_SECRET_READ = "vault.kv.read"
_SCOPES = [pytest.param(None, id="install"), pytest.param(_TENANT, id="tenant")]


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", _SCOPES)
async def test_a_secret_read_the_policy_file_names_says_every_call_waits(
    scope: uuid.UUID | None,
) -> None:
    rows = await _register_all()
    read = next(row for row in rows if row.op_id == _SECRET_READ)
    await _store_policy(scope, _names(_SECRET_READ))

    (note,) = await wait_notes(_TENANT, [_entry(read)])

    assert note.reason == (
        f"op {_SECRET_READ!r} is named in the policy file under approvals.operations. A run "
        "approval does not cover it: each call waits for a person"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scope", "named"),
    [
        pytest.param(None, "the install", id="install"),
        pytest.param(_TENANT, "this tenant", id="tenant"),
    ],
)
async def test_a_secret_read_under_an_unreadable_policy_says_every_call_waits(
    scope: uuid.UUID | None, named: str
) -> None:
    rows = await _register_all()
    read = next(row for row in rows if row.op_id == _SECRET_READ)
    await _store_policy(scope, {"approvals": {"levels": {"dangerous": 42}}})

    (note,) = await wait_notes(_TENANT, [_entry(read)])

    assert note.reason.startswith(f"op {_SECRET_READ!r}: the stored policy of {named} cannot")
    assert note.reason.endswith("each call waits for a person")


@pytest.mark.asyncio
async def test_a_secret_read_without_a_policy_rule_keeps_the_reveal_note() -> None:
    """The second tenant's rule does not reach the first tenant's list."""
    rows = await _register_all()
    read = next(row for row in rows if row.op_id == _SECRET_READ)
    await _store_policy(_OTHER_TENANT, _names(_SECRET_READ))

    (note,) = await wait_notes(_TENANT, [_entry(read)])

    assert "approvals.operations" not in note.reason
    assert "reveal_secret" in note.reason
