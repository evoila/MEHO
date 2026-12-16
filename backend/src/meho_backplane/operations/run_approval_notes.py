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

Two more kinds of entry pass the check of a request although a run
approval does not cover their calls; each gets a note too:

* an operation that the policy file names under ``approvals.operations``
  (or a part of the stored policy that cannot be read: MEHO then acts as
  if it named the operation). Every call waits for a person;
* an operation with a check by the values of each call
  (:func:`~meho_backplane.operations.grant_cover_check.has_grant_cover_check`),
  for example a Keycloak write in a protected realm. The values are not
  known when the request is made, so the note says that a call the check
  refuses waits for a person.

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
from meho_backplane.operations.grant_cover_check import has_grant_cover_check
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
from meho_backplane.policy.approvals_part import operation_rule_for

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

    if not entries:
        return []
    install_document, tenant_document = await _policy_documents(tenant_id)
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
        if reason is None and (descriptor is None or leaves_out_a_fact(descriptor)):
            reason = _credential_wait_note(entry.op_id, stored_class)
        if reason is None:
            # A policy rule makes every call wait, so it goes ahead of the
            # reveal note, which is about some calls only.
            reason = _policy_rule_note(entry.op_id, install_document, tenant_document)
        if reason is None:
            reason = _reveal_note(entry.op_id, stored_class)
        if reason is None:
            reason = _call_check_note(entry.op_id)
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


async def _policy_documents(tenant_id: uuid.UUID) -> tuple[Any, Any]:
    """The install's and the tenant's stored policy files; the default file for the install.

    The same files the policy gate reads for a call.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.policy.service import builtin_install_document
    from meho_backplane.policy.store import _documents

    async with get_sessionmaker()() as session:
        install, tenant = await _documents(session, tenant_id)
    install_document = install.document if install is not None else builtin_install_document()
    return install_document, tenant.document if tenant is not None else None


def _policy_rule_note(op_id: str, install_document: Any, tenant_document: Any) -> str | None:
    """The note for an op the policy file makes wait on every call; else ``None``."""
    rule = operation_rule_for(op_id, install_document, tenant_document)
    if rule is not None and rule.not_readable:
        return (
            f"op {op_id!r}: the stored policy of {rule.not_readable} cannot be read, so MEHO "
            "acts as if it names this operation. A run approval does not cover it: each call "
            "waits for a person"
        )
    if rule is not None:
        return (
            f"op {op_id!r} is named in the policy file under approvals.operations. A run "
            "approval does not cover it: each call waits for a person"
        )
    return None


def _call_check_note(op_id: str) -> str | None:
    """The note for an op with a check by the values of each call; else ``None``."""
    if has_grant_cover_check(op_id):
        return (
            f"op {op_id!r} checks the values of each call, for example a Keycloak write in a "
            "protected realm. A run approval does not cover a call that this check refuses: "
            "such a call waits for a person"
        )
    return None


async def _named_target(tenant_id: uuid.UUID, entry: RunApprovalEntry) -> Any:
    """The target *entry* names, resolved in *tenant_id*; ``None`` when it names or finds none."""
    if entry.target_id is None:
        return None
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.targets.resolver import resolve_target_by_id

    async with get_sessionmaker()() as session:
        return await resolve_target_by_id(session, tenant_id, entry.target_id)


def _credential_wait_note(op_id: str, stored_class: str | None) -> str | None:
    """The note for an op whose every call waits by the class rule, or ``None``."""
    if credential_call_waits(op_id, stored_class):
        action = (
            "uses a credential"
            if only_uses_credential(op_id, stored_class)
            else "reads, writes or makes a credential"
        )
        return (
            f"op {op_id!r} {action}. A run approval never covers it: each call waits for a person"
        )
    return None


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
