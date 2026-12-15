# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Entries of a run approval that each wait for a person.

The answer of show and approve names an entry in ``entries_that_wait``
when a run approval does not cover its calls, so the add-on that asks and
the person who approves both see it.

An operation that declares all nine facts is covered by its level in
force, the check a request passes
(:func:`~meho_backplane.operations.service_grants.cover_refusal_by_level`),
with the target the entry names, resolved in the tenant of the request.
It gets a note when that check refuses it now, for example after a raise
of its level. An operation that leaves out a fact keeps the class rule: a
run approval never covers one that reads, writes or makes a credential. A
read that returns no secret value runs at once and gets no note. A read that hides its
values unless the call has ``reveal_secret`` (``vault.kv.read``) gets a note
about those calls only: over a token, the command line or MCP such a call is
refused and makes no approval request, and from the web console it waits.

An entry that names a target MEHO no longer finds gets a note of its own:
the target is gone, and the list cannot be approved. The approve refuses
such a list (``_entry_target`` in
:mod:`~meho_backplane.operations.run_approvals`), so the note never
describes the entry as if it had no target.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from meho_backplane.operations.attribute_rules import leaves_out_a_fact
from meho_backplane.operations.credential_read import has_credential_read_floor
from meho_backplane.operations.reveal_console_only import REVEAL_RULE_TEXT
from meho_backplane.operations.run_approval_schemas import (
    RunApprovalEntry,
    RunApprovalRead,
    RunApprovalWaitNote,
)
from meho_backplane.operations.service_grants import (
    cover_refusal_by_level,
    credential_call_waits,
    only_uses_credential,
)

__all__ = ["target_gone_note", "wait_notes", "with_wait_notes"]


def target_gone_note(target_id: uuid.UUID) -> str:
    """The note for an entry whose named target MEHO no longer finds."""
    return (
        f"target {target_id} was not found in this tenant: it is gone. This list cannot "
        "be approved. Revoke this request and ask again with a target that exists"
    )


async def wait_notes(
    tenant_id: uuid.UUID, entries: Sequence[RunApprovalEntry]
) -> list[RunApprovalWaitNote]:
    """The entries of *entries* whose calls wait for a person under a run approval.

    See the module text: the level check for an operation that declares all
    nine facts, and the class rule
    (:func:`~meho_backplane.operations.service_grants.credential_call_waits`,
    with the class stored on the operation's row when MEHO finds it) for
    one that leaves out a fact.
    """
    from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id

    notes: list[RunApprovalWaitNote] = []
    for index, entry in enumerate(entries):
        product, version, impl_id = parse_connector_id(entry.connector_id)
        descriptor = await lookup_descriptor(
            tenant_id=tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=entry.op_id,
        )
        stored_class = getattr(descriptor, "op_class", None) if descriptor is not None else None
        reason = None
        target = await _named_target(tenant_id, entry)
        if entry.target_id is not None and target is None:
            # The approve refuses a list with a target that is gone. Say so,
            # and do not work the entry out as if it named no target.
            reason = target_gone_note(entry.target_id)
        elif descriptor is not None:
            # The level in force on the target the entry names, so its "high
            # risk" mark counts, also for an entry that leaves out a fact.
            reason = await cover_refusal_by_level(
                tenant_id, entry.op_id, descriptor, target, cover="run approval"
            )
        if reason is None:
            reason = (
                _reveal_note(entry.op_id, stored_class)
                if descriptor is not None and not leaves_out_a_fact(descriptor)
                else _wait_reason(entry.op_id, stored_class)
            )
        if reason is None:
            continue
        notes.append(
            RunApprovalWaitNote(
                entry=index,
                connector_id=entry.connector_id,
                op_id=entry.op_id,
                reason=reason,
            )
        )
    return notes


async def _named_target(tenant_id: uuid.UUID, entry: RunApprovalEntry) -> Any:
    """The target *entry* names, resolved in *tenant_id*; ``None`` when it names or finds none."""
    if entry.target_id is None:
        return None
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.targets.resolver import resolve_target_by_id

    async with get_sessionmaker()() as session:
        return await resolve_target_by_id(session, tenant_id, entry.target_id)


def _wait_reason(op_id: str, stored_class: str | None) -> str | None:
    """The note for *op_id*, or ``None`` when none of its calls wait."""
    if credential_call_waits(op_id, stored_class):
        action = (
            "uses a credential"
            if only_uses_credential(op_id, stored_class)
            else "reads, writes or makes a credential"
        )
        return (
            f"op {op_id!r} {action}. A run approval never covers it: each call waits for a person"
        )
    return _reveal_note(op_id, stored_class)


def _reveal_note(op_id: str, stored_class: str | None) -> str | None:
    """The note for a read that shows a secret only with ``reveal_secret``, or ``None``."""
    if has_credential_read_floor(op_id, reveal_secret=True, stored_op_class=stored_class):
        return (
            f"op {op_id!r} reads a credential. A run approval never covers a call with "
            "reveal_secret. Over a token, the command line or MCP such a call is refused "
            f"before any approval request exists: it does not wait. {REVEAL_RULE_TEXT} "
            "A call from the web console waits for a person"
        )
    return None


async def with_wait_notes(read: RunApprovalRead) -> RunApprovalRead:
    """*read* with ``entries_that_wait`` filled."""
    notes = await wait_notes(read.tenant_id, read.entries)
    return read.model_copy(update={"entries_that_wait": notes})
