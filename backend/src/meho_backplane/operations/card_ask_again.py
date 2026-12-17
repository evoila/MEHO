# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A note on the approval card: the steps of the run that may ask for their own approval.

The card makes no promise about a step: it lists, it does not foretell.
``card_steps_ask_again`` holds ``[connector id, operation id]`` for every
step of the run, except a step that its own stored declaration proves a
plain read (:func:`_plain_read`). Each entry means "may ask". With one
entry or more, the card also carries :data:`ASK_AGAIN_NOTE`. The note
decides nothing; see ``docs/codebase/approvals.md``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

__all__ = ["ASK_AGAIN_KEY", "ASK_AGAIN_NOTE", "ASK_AGAIN_NOTE_KEY", "with_ask_again"]

#: The key of the list of steps that may ask for their own approval.
ASK_AGAIN_KEY: Final[str] = "card_steps_ask_again"
#: The key of the sentence about the later write steps.
ASK_AGAIN_NOTE_KEY: Final[str] = "card_ask_again_note"
ASK_AGAIN_NOTE: Final[str] = (
    "After a step asked for its own approval, each later write step of this run that needs a "
    "person asks for a new approval as well. A step that a standing grant covers runs with no "
    "question. A read step can also wait for a person when the stored policy says so."
)


async def with_ask_again(
    session: AsyncSession,
    tenant_id: Any,
    proposed_effect: dict[str, Any],
    op_id: str,
    connector_id: str,
    *,
    note: bool,
) -> dict[str, Any]:
    """*proposed_effect* with the steps of its card that may ask for their own approval.

    *note* is false for a card made in a run that goes on after an approval:
    it then gets no note. A note that *proposed_effect* brings is never kept.
    """
    from meho_backplane.operations.approved_run_rights import card_steps_of

    effect = {
        key: value
        for key, value in proposed_effect.items()
        if key not in (ASK_AGAIN_KEY, ASK_AGAIN_NOTE_KEY)
    }
    if not note:
        return effect
    found = [
        step
        for step in card_steps_of(op_id, connector_id)
        if not await _plain_read(session, tenant_id, *step)
    ]
    if not found:
        return effect
    return {**effect, ASK_AGAIN_KEY: found, ASK_AGAIN_NOTE_KEY: ASK_AGAIN_NOTE}


async def _plain_read(session: AsyncSession, tenant_id: Any, connector_id: str, op_id: str) -> bool:
    """True only when the stored declaration of *op_id* on *connector_id* proves a plain read.

    A declared read with a stored row at ``safe`` that handles no credential,
    has no approval flag and no address parameter, and that no rule of the
    call can make wait. A step with no stored row is no plain read.
    """
    from meho_backplane.op_classes import has_param_rule, is_root_shell, needs_per_call_approval
    from meho_backplane.operations._lookup import parse_connector_id
    from meho_backplane.operations.call_level import stored_row_of, with_stored_facts
    from meho_backplane.operations.caller_address import has_caller_address
    from meho_backplane.operations.grant_cover_check import has_grant_cover_check
    from meho_backplane.operations.service_grants import credential_call_waits
    from meho_backplane.operations.write_steps import is_write_step, step_gate_row

    if await is_write_step(tenant_id, connector_id, op_id, session=session):
        return False
    row = step_gate_row(connector_id, op_id)
    stored = stored_row_of(await with_stored_facts(tenant_id, row, session=session))
    if stored is None:
        return False
    product, _version, impl_id = parse_connector_id(connector_id)
    return not (
        stored.credential != "none"
        or stored.requires_approval
        or stored.safety_level != "safe"
        or stored.caller_address is not False
        or has_caller_address(stored.parameter_schema)
        or credential_call_waits(op_id, stored.op_class)
        or needs_per_call_approval(op_id, product, impl_id)
        or has_param_rule(op_id)
        or has_grant_cover_check(op_id)
        or is_root_shell(op_id)
    )
