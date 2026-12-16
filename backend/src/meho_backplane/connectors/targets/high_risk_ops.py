# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Set the "high risk" mark on a target, and take it off.

Two targetless typed operations of the target registry:

* ``targets.mark_high_risk(target_id)`` stores the mark with the source
  ``admin``.
* ``targets.unmark_high_risk(target_id, reason)`` takes the mark off.

On a high-risk target, a call that changes rights, or that stores or makes
a credential, has the level ``destructive``: it waits for a person and only
an Admin approves it (:func:`~meho_backplane.policy.level.level_in_force`).
So the mark decides who must approve calls on the target.

Both operations are registered ``destructive``. Every call waits for a
person, needs a preview first, and no grant covers it. The preview names
the target, its product and address, and what changes.

Who may ask, and who approves:

* **Set.** A person needs the ``tenant_admin`` role to ask (the role
  floor). The call is ``destructive``, and the one approve rule
  (:func:`~meho_backplane.policy.approve_rule.may_approve`) decides at
  that level: an Admin or a Platform Admin approves. A Platform Admin
  counts as Admin in every tenant, whatever role group they have there,
  both to ask and to approve.
* **Take off.** A person needs to be a Platform Admin
  (:func:`unmark_requester_refusal`), and only a Platform Admin approves
  (:func:`~meho_backplane.operations.grant_approval.register_platform_admin_approves`).
  The role floor is ``tenant_admin`` too; a Platform Admin counts as Admin
  in every tenant, so it limits no Platform Admin. The take-off is
  registered as a change of rights, so the approve needs a click in the
  web console; the command line and REST refuse every approver.
* A person below the role is refused. An agent login or a service login
  waits for a person, as for every operation.

What a take-off refuses, for everyone (:func:`take_off_refusal`):

* a mark that MEHO set (source ``meho``), and a target that is one of
  MEHO's own components now
  (:func:`~meho_backplane.targets.high_risk.meho_own_reason`);
* every Keycloak target. A take-off there needs a check of the target's
  login keys, and MEHO cannot read them yet.

The refusal comes before the call waits (the park check), and again when
an approved call runs: the target can change while the call waits.

The target is named by its id, never by name. It is found only when the
caller may see it (:func:`_find`): a target of another tenant, for a
hosted agent a target of a connector outside the agent's list, and for an
MCP session a target of a connector outside its profile, counts as not
there, in the preview, before the call waits and when it runs. The
preview of an id that names no such target says so and shows no target. It
has no "what else is affected" block, so a call with its hash does not
wait: MEHO refuses it.

A call can also carry a target of its own (``target`` of
``call_operation``). It must be the target that ``target_id`` names. A
call that names two targets is refused before it waits, and again when it
runs.

MEHO's policy is checked for the target the call changes. The dispatcher
checks the call with no target, because the target is named in the params.
So the check before the wait asks the policy gate again with the found
target (:func:`_before_wait_check`), and an approved run asks it again for
the login that asked (:func:`_refuse_if_asker_may_not_now`). A rule for
this one target counts in both, for example an agent grant that refuses
it.

The approval card holds the target as it is at the request
(:data:`STATE_KEY`): its name, product, address and stored mark. Right
before an approved call runs, MEHO reads the target again and refuses the
run when one of them changed
(:func:`~meho_backplane.operations.approval_state_pin.register_state_pin`).
The handler compares once more, on the locked row and in the transaction
that changes the mark (:func:`_refuse_if_changed_since_approval`), so a
change that commits in between changes nothing.

The audit row of a run names the target in ``target_id``
(:func:`~meho_backplane.operations.audit_changed_target.name_changed_target`).
So do the audit rows of the approval request, and the row of a run that
MEHO refuses before the handler because the target is not the one on the
card (:func:`~meho_backplane.operations.audit_changed_target.register_card_target`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

import structlog

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import TenantRole, is_human_principal
from meho_backplane.connectors.targets.ops import (
    _GROUP_KEY,
    _GROUP_WHEN_TO_USE,
    TARGETS_REGISTRY_CONNECTOR_ID,
    _parse_target_id,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import PermissionVerdict
from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
from meho_backplane.operations._park_check import register_park_check
from meho_backplane.operations._preview import (
    BLAST_RADIUS_KEY,
    approved_preview,
    register_preview_builder,
)
from meho_backplane.operations._preview_steps import agent_acts
from meho_backplane.operations._validate import (
    params_problem,
    policy_gate,
    register_params_check,
)
from meho_backplane.operations.approval_state_pin import register_state_pin
from meho_backplane.operations.approved_run_rights import RightsRefusal, approved_call_refusal_on
from meho_backplane.operations.audit_changed_target import (
    name_changed_target,
    register_card_target,
)
from meho_backplane.operations.change_reason import reason_refusal
from meho_backplane.operations.grant_approval import (
    register_platform_admin_approves,
    register_rights_change_op,
)
from meho_backplane.operations.role_floors import register_requester_check, register_role_floor
from meho_backplane.operations.secondary_target_policy import (
    approved_requester_sub,
    seen_by_caller,
)
from meho_backplane.operations.typed_register import (
    register_typed_op_registrar,
    register_typed_operation,
)
from meho_backplane.own_message import ConnectorOwnMessage
from meho_backplane.targets.high_risk import (
    SOURCE_ADMIN,
    SOURCE_MEHO,
    high_risk_view,
    is_keycloak_target,
    mark_meho_own,
    meho_own_reason,
    read_settings,
)
from meho_backplane.targets.resolver import resolve_target_by_id

if TYPE_CHECKING:
    import uuid
    from collections.abc import Mapping

    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.auth.operator import Operator
    from meho_backplane.operations._preview import PreviewContext
    from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = [
    "MARK_CHANGE",
    "ONLY_PLATFORM_ADMIN_APPROVES",
    "STATE_KEY",
    "TARGETS_MARK_HIGH_RISK_OP_ID",
    "TARGETS_UNMARK_HIGH_RISK_OP_ID",
    "UNMARK_CHANGE",
    "ApprovedCallRefusedError",
    "build_mark_high_risk_preview",
    "build_unmark_high_risk_preview",
    "register_targets_high_risk_operations",
    "take_off_refusal",
    "targets_mark_high_risk",
    "targets_unmark_high_risk",
    "unmark_requester_refusal",
]

TARGETS_MARK_HIGH_RISK_OP_ID: Final[str] = "targets.mark_high_risk"
TARGETS_UNMARK_HIGH_RISK_OP_ID: Final[str] = "targets.unmark_high_risk"

#: What the preview of each operation says will change.
MARK_CHANGE: Final[str] = (
    "On this target, every call that changes rights, or that stores or makes a "
    "credential, will need an Admin to approve it."
)
UNMARK_CHANGE: Final[str] = (
    "On this target, the extra need for an Admin that the mark adds goes away; "
    "every operation keeps its own approval rules."
)

#: What the preview says about bringing the earlier state back.
MARK_CAN_BE_TAKEN_OFF: Final[str] = "A Platform Admin can take the mark off again."
MARK_STAYS_ON_KEYCLOAK: Final[str] = (
    "This cannot be undone: MEHO refuses to take the high risk mark off a Keycloak "
    "target, so this target stays high risk after the call."
)
MARK_STAYS_ON_MEHO_OWN: Final[str] = (
    "This cannot be undone: the target is one of MEHO's own components, so MEHO stores "
    "its own mark, and nobody can take that mark off."
)
UNMARK_CAN_BE_SET_AGAIN: Final[str] = "An Admin can set the mark again."

#: The card key that holds the target as it is at the request. An approved
#: call runs only while the target still has these values.
STATE_KEY: Final[str] = "target_now"

#: Why only a Platform Admin approves a take-off. The approve refusal says it.
ONLY_PLATFORM_ADMIN_APPROVES: Final[str] = (
    "This request takes the high risk mark off a target. Only a Platform Admin may approve it."
)

_NEEDS_PLATFORM_ADMIN: Final[str] = (
    f"{TARGETS_UNMARK_HIGH_RISK_OP_ID} needs a Platform Admin: only a Platform Admin "
    "may ask to take the high risk mark off a target, and only a Platform Admin approves it"
)
_MEHO_OWN: Final[str] = (
    "this target is one of MEHO's own components, so MEHO keeps its high risk mark. "
    "Nobody can take this mark off; nothing was changed"
)
_KEYCLOAK_KEYS_UNREADABLE: Final[str] = (
    "MEHO cannot read the login keys of a Keycloak target yet, so it cannot check that "
    "this target is not MEHO's own login system. The target stays high risk; nothing was changed"
)
_CHANGED_SINCE_APPROVAL: Final[str] = (
    "the target changed after the approval: its name, product, address or stored mark "
    "is not the one on the approval card. Nothing was changed; send a new request"
)
_TWO_TARGETS: Final[str] = (
    "this call names two targets: one in `target` and another one in `target_id`. "
    "Name the target only in `target_id`. Nothing was changed"
)
_REASON_MAX_LENGTH: Final[int] = 500


class ApprovedCallRefusedError(ConnectorOwnMessage, ValueError):
    """The approved call may not act on its target now; nothing was changed.

    The message is MEHO's refusal text (policy rule, grant pattern, login
    names; no vendor text, no secret). ``reason_code`` names the rule that
    refused, as on the refusal of any other approved call.
    """

    def __init__(self, refusal: RightsRefusal) -> None:
        super().__init__(refusal.text)
        self.answer_facts: dict[str, Any] = {"reason_code": refusal.code}


_TARGET_ID_SCHEMA: Final[dict[str, Any]] = {
    "type": "string",
    "format": "uuid",
    "description": (
        "UUID of the target, as `list_targets` returns it in `id`. Never the "
        "name: a name or alias could point at another target. Only targets of "
        "your own tenant are found."
    ),
}

_MARK_PARAMETER_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "properties": {"target_id": _TARGET_ID_SCHEMA},
    "required": ["target_id"],
    "additionalProperties": False,
    "examples": [{"target_id": "<target-uuid>"}],
}

_UNMARK_PARAMETER_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "properties": {
        "target_id": _TARGET_ID_SCHEMA,
        "reason": {
            "type": "string",
            "minLength": 1,
            "maxLength": _REASON_MAX_LENGTH,
            "description": (
                "Why the mark is taken off, in plain words. The approver reads "
                "it. Never put a secret here."
            ),
        },
    },
    "required": ["target_id", "reason"],
    "additionalProperties": False,
    "examples": [{"target_id": "<target-uuid>", "reason": "<why the mark is not needed>"}],
}

_RESPONSE_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "properties": {
        "target_id": {"type": "string", "description": "UUID of the target."},
        "name": {"type": "string", "description": "Name of the target."},
        "product": {"type": "string", "description": "Product of the target."},
        "host": {"type": "string", "description": "Host of the target."},
        "high_risk": {
            "type": "boolean",
            "description": "Whether the target has the stored mark after the call.",
        },
        "high_risk_source": {
            "type": ["string", "null"],
            "description": "Who set the stored mark: `meho` or `admin`. null with no mark.",
        },
        "changed": {
            "type": "boolean",
            "description": "false when the target already was in this state.",
        },
    },
    "required": [
        "target_id",
        "name",
        "product",
        "host",
        "high_risk",
        "high_risk_source",
        "changed",
    ],
}

_OUTPUT_SHAPE: Final[str] = (
    "{'target_id', 'name', 'product', 'host', 'high_risk', 'high_risk_source', 'changed'}"
)

_MARK_LLM_INSTRUCTIONS: Final[dict[str, Any]] = {
    "when_to_call": (
        "A person asks you to mark a target as high risk, for example the "
        "cluster MEHO runs on. After it, calls on the target that change "
        "rights or write a credential need an Admin."
    ),
    "preconditions": (
        "A person needs the `tenant_admin` role; any lower role is refused. "
        "Call preview_operation first and send its `preview_hash`. Each call "
        "waits until an Admin approves it. Get the target's `id` from "
        "list_targets; do not pass a name."
    ),
    "parameter_hints": {"target_id": "Required. The target's UUID from list_targets."},
    "output_shape": _OUTPUT_SHAPE,
    "next_step": "The call waits for approval and then runs with the same params.",
}

_UNMARK_LLM_INSTRUCTIONS: Final[dict[str, Any]] = {
    "when_to_call": (
        "A Platform Admin asks you to take the high risk mark off a target that an admin marked."
    ),
    "preconditions": (
        "A person needs to be a Platform Admin; anyone else is refused. Call "
        "preview_operation first and send its `preview_hash`. Each call waits "
        "until a Platform Admin approves it in the web console. MEHO refuses "
        "the call for one of its own components and for a Keycloak target."
    ),
    "parameter_hints": {
        "target_id": "Required. The target's UUID from list_targets.",
        "reason": "Required. Why the mark is taken off, in plain words. No secret.",
    },
    "output_shape": _OUTPUT_SHAPE,
    "next_step": "The call waits for approval and then runs with the same params.",
}


def unmark_requester_refusal(operator: Operator, params: dict[str, Any]) -> str | None:
    """Why *operator* may not ask for a take-off, or ``None`` when it may.

    A person must be a Platform Admin. An agent login, a service login and
    a hosted agent run are not refused here: such a call waits for a
    person, and only a Platform Admin approves it.
    """
    del params  # every take-off has the same rule
    if not is_human_principal(operator) or resolve_actor_sub() is not None:
        return None
    return None if operator.platform_admin else _NEEDS_PLATFORM_ADMIN


def take_off_refusal(row: Any) -> str | None:
    """Why the mark of the target *row* cannot be taken off, or ``None``.

    Refused for a mark that MEHO set, for a target that is one of MEHO's
    own components now (also when MEHO cannot read its settings), and for
    every Keycloak target.
    """
    if row.high_risk_source == SOURCE_MEHO or meho_own_reason(row, read_settings()) is not None:
        return _MEHO_OWN
    if is_keycloak_target(row):
        return _KEYCLOAK_KEYS_UNREADABLE
    return None


def _unmark_params_problem(params: dict[str, Any]) -> dict[str, Any] | None:
    """Refuse an empty reason, and a reason that looks like a secret, before the call waits."""
    reason = params.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return params_problem(
            "reason",
            "a reason in plain words",
            "Say why the mark is taken off. Nothing was changed.",
        )
    refusal = reason_refusal(reason)
    if refusal is not None:
        return params_problem("reason", "a reason that holds no secret", refusal)
    return None


def _no_target(target_id: object) -> str:
    return f"no live target with id {target_id} in your tenant; nothing was changed"


def _state(row: Any) -> dict[str, Any]:
    """The stored values of *row* that an approved run compares with the approval card."""
    return {
        "name": row.name,
        "product": row.product,
        "host": row.host,
        "port": row.port,
        "fqdn": row.fqdn,
        "tls_server_name": row.tls_server_name,
        "high_risk": bool(row.high_risk),
        "high_risk_source": row.high_risk_source,
    }


async def _find(
    session: AsyncSession, operator: Operator, target_id: uuid.UUID, *, lock: bool = False
) -> Any:
    """The live target with *target_id* that *operator* may see, or ``None``.

    The row is found by id in the operator's tenant only. A hosted agent
    with a list of connectors sees only the targets of those connectors, as
    in every other call; a target outside the list counts as not there. So
    does a target of a connector outside the profile of an MCP session, as
    in ``list_targets``. In the run of an approved request that is the
    profile of the session that asked, whoever runs the request
    (:func:`~meho_backplane.operations.secondary_target_policy.seen_by_caller`).
    *lock* locks the row until the transaction ends.
    """
    return await seen_by_caller(
        operator,
        await resolve_target_by_id(session, operator.tenant_id, target_id, for_update=lock),
    )


def _names_other_target(target: Any, row: Any) -> bool:
    """True when the call carries a target of its own that is not *row*."""
    return target is not None and getattr(target, "id", None) != row.id


async def _refuse_if_asker_may_not_now(
    operator: Operator, op_id: str, target_id: uuid.UUID, params: dict[str, Any]
) -> None:
    """Refuse the approved run of *op_id* when who asked may not ask for it on this target now.

    The dispatcher's one check of the approved call runs on the call as it
    was approved, which names no target. This checks the approved call again
    on the target it changes
    (:func:`~meho_backplane.operations.approved_run_rights.approved_call_refusal_on`):
    the rights of who asked on that target, so a rule for that one target
    counts, also one that was made while the call waited, and the level of
    the call on that target against the approval. The audit row of the
    refused run names the target. A call that is not the approved run of a
    request is not checked here.
    """
    if approved_preview(op_id) is None:
        return
    async with get_sessionmaker()() as session:
        row = await _find(session, operator, target_id)
    if row is None:
        raise ValueError(_no_target(target_id))
    name_changed_target(row.id)
    product, version, impl_id = parse_connector_id(TARGETS_REGISTRY_CONNECTOR_ID)
    descriptor = await lookup_descriptor(
        tenant_id=operator.tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )
    if descriptor is None:
        raise ValueError(f"{op_id} is not registered, so MEHO cannot check who asked for it")
    refusal = await approved_call_refusal_on(
        operator=operator,
        requester_runs=agent_acts(operator) or approved_requester_sub() == operator.sub,
        descriptor=descriptor,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        target=row,
        params=params,
    )
    if refusal is not None:
        raise ApprovedCallRefusedError(refusal)


def _refuse_if_changed_since_approval(op_id: str, row: Any) -> None:
    """Refuse the approved run of *op_id* when *row* is not the target on the approval card.

    The caller holds the lock of *row*, so no other change can come between
    this comparison and the change of the mark. A card that does not show
    the target is refused too. A call that is not the approved run of a
    request has no card and is not compared.
    """
    card = approved_preview(op_id)
    if card is None:
        return
    if card.get(f"{STATE_KEY}_available") is not True or card.get(STATE_KEY) != _state(row):
        raise ValueError(_CHANGED_SINCE_APPROVAL)


async def _locked_target(
    session: AsyncSession, operator: Operator, op_id: str, target: Any, target_id: uuid.UUID
) -> Any:
    """The locked row a run of *op_id* changes; a :class:`ValueError` when it must not run.

    *target* is the target the call carries, or ``None``. The audit row of
    the run gets the id of the row.
    """
    row = await _find(session, operator, target_id, lock=True)
    if row is None:
        raise ValueError(_no_target(target_id))
    name_changed_target(row.id)
    structlog.contextvars.bind_contextvars(target_id=str(row.id), target_name=row.name)
    if _names_other_target(target, row):
        raise ValueError(_TWO_TARGETS)
    _refuse_if_changed_since_approval(op_id, row)
    return row


def _answer(row: Any, *, changed: bool) -> dict[str, Any]:
    return {
        "target_id": str(row.id),
        "name": row.name,
        "product": row.product,
        "host": row.host,
        "high_risk": bool(row.high_risk),
        "high_risk_source": row.high_risk_source,
        "changed": changed,
    }


async def targets_mark_high_risk(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Store the high risk mark on one target of the operator's tenant.

    Op-id: ``targets.mark_high_risk``. The row is found by id, among the
    targets the operator may see, and locked until the change commits. A
    target that is one of MEHO's own components gets the source ``meho``;
    every other target gets ``admin``. A stored mark is kept as it is. A
    missing or deleted target, a target that is not the one on the
    approval card, a second target in *target* and a refusal of the policy
    for who asked are a :class:`ValueError`.
    """
    op_id = TARGETS_MARK_HIGH_RISK_OP_ID
    target_id = _parse_target_id(params)
    await _refuse_if_asker_may_not_now(operator, op_id, target_id, params)
    async with get_sessionmaker()() as session, session.begin():
        row = await _locked_target(session, operator, op_id, target, target_id)
        before = (row.high_risk, row.high_risk_source)
        mark_meho_own(row)
        if not row.high_risk:
            row.high_risk = True
            row.high_risk_source = SOURCE_ADMIN
        return _answer(row, changed=(row.high_risk, row.high_risk_source) != before)


async def targets_unmark_high_risk(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Take the high risk mark off one target of the operator's tenant.

    Op-id: ``targets.unmark_high_risk``. The row is found by id, among the
    targets the operator may see, and locked until the change commits. The
    checks of :func:`take_off_refusal` run again on the locked row; a
    refusal, a missing reason, a missing or deleted target, a target that
    is not the one on the approval card, a second target in *target* and a
    refusal of the policy for who asked are a :class:`ValueError`, and
    nothing is changed then.
    """
    op_id = TARGETS_UNMARK_HIGH_RISK_OP_ID
    target_id = _parse_target_id(params)
    problem = _unmark_params_problem(params)
    if problem is not None:
        raise ValueError(f"reason: {problem['remediation']}")
    await _refuse_if_asker_may_not_now(operator, op_id, target_id, params)
    async with get_sessionmaker()() as session, session.begin():
        row = await _locked_target(session, operator, op_id, target, target_id)
        refusal = take_off_refusal(row)
        if refusal is not None:
            raise ValueError(refusal)
        changed = bool(row.high_risk)
        if changed:
            row.high_risk = False
            row.high_risk_source = None
        return _answer(row, changed=changed)


async def _load(ctx: PreviewContext) -> Any:
    """The target the call names, as the caller may see it, or ``None``.

    ``None`` also for an id that is not a UUID: no target has it.
    """
    try:
        target_id = _parse_target_id(ctx.params)
    except ValueError:
        return None
    async with get_sessionmaker()() as session:
        return await _find(session, ctx.operator, target_id)


async def _before_wait_check(ctx: PreviewContext) -> str | None:
    """Refuse a call that must not wait for approval; ``None`` lets it wait.

    * A call that carries a target of its own that is not the target
      ``target_id`` names.
    * A call that MEHO's policy refuses for the target it changes. The
      dispatcher asked the policy gate with the target of the call; here
      the gate is asked with the found target, so a rule for this one
      target counts (for example an agent grant that refuses it).
    * A take-off that MEHO never does (:func:`take_off_refusal`).

    An id that names no target the caller may see is not refused here: the
    preview says that there is no such target, and shows none. Such a call
    never waits.
    """
    row = await _load(ctx)
    if row is None:
        return None
    if _names_other_target(ctx.target, row):
        return _TWO_TARGETS
    verdict, reason = await policy_gate(
        operator=ctx.operator,
        descriptor=ctx.descriptor,
        target=row,
        connector_id=ctx.connector_id,
        params=ctx.params,
        decide_only=True,
    )
    if verdict is PermissionVerdict.DENY:
        return f"MEHO's policy refuses this call on this target ({reason}). Nothing was changed"
    if ctx.descriptor.op_id == TARGETS_UNMARK_HIGH_RISK_OP_ID:
        return take_off_refusal(row)
    return None


def _preview(
    op_id: str, row: Any, *, change: str, result_if_run: str, undo: str, permanent: bool
) -> dict[str, Any]:
    """The preview of *op_id* for the target *row*, with the "what else is affected" block.

    :data:`STATE_KEY` holds the stored values an approved run compares: the
    name, the product, the address and the stored mark. *undo* says whether
    the earlier state of this target can be brought back; *permanent* is
    true when it cannot.
    """
    marked, source = high_risk_view(row)
    target = {
        "id": str(row.id),
        "name": row.name,
        "product": row.product,
        "host": row.host,
        "fqdn": row.fqdn,
    }
    return {
        "action": op_id,
        "target": target,
        "high_risk_now": marked,
        "high_risk_source_now": source,
        f"{STATE_KEY}_available": True,
        STATE_KEY: _state(row),
        "change": change,
        "undo": undo,
        "result_if_run": result_if_run,
        BLAST_RADIUS_KEY: {
            "object": {"kind": "target", **target},
            "children": [],
            "irreversibility": "permanent" if permanent else "reversible",
        },
    }


def _mark_undo(row: Any) -> str:
    """What the preview of a set says about taking the mark of *row* off again.

    MEHO never takes the mark off one of its own components or off a
    Keycloak target (:func:`take_off_refusal`), so a set there stays.
    """
    if row.high_risk_source == SOURCE_MEHO or meho_own_reason(row, read_settings()) is not None:
        return MARK_STAYS_ON_MEHO_OWN
    if is_keycloak_target(row):
        return MARK_STAYS_ON_KEYCLOAK
    return MARK_CAN_BE_TAKEN_OFF


def _missing_target_preview(op_id: str) -> dict[str, Any]:
    return {
        "action": op_id,
        "target": None,
        "result_if_run": "fails",
        "note": "no live target with this id in your tenant",
    }


async def build_mark_high_risk_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Name the target ``targets.mark_high_risk`` would mark, and what changes. Reads only."""
    row = await _load(ctx)
    if row is None:
        return _missing_target_preview(TARGETS_MARK_HIGH_RISK_OP_ID)
    undo = _mark_undo(row)
    return _preview(
        TARGETS_MARK_HIGH_RISK_OP_ID,
        row,
        change=MARK_CHANGE,
        result_if_run="already marked" if row.high_risk else "marked",
        undo=undo,
        permanent=undo != MARK_CAN_BE_TAKEN_OFF,
    )


async def build_unmark_high_risk_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Name the target ``targets.unmark_high_risk`` would change, and what changes. Reads only."""
    row = await _load(ctx)
    if row is None:
        return _missing_target_preview(TARGETS_UNMARK_HIGH_RISK_OP_ID)
    preview = _preview(
        TARGETS_UNMARK_HIGH_RISK_OP_ID,
        row,
        change=UNMARK_CHANGE,
        result_if_run="mark taken off" if row.high_risk else "no mark to take off",
        undo=UNMARK_CAN_BE_SET_AGAIN,
        permanent=False,
    )
    preview["reason"] = ctx.params.get("reason")
    preview["approver"] = ONLY_PLATFORM_ADMIN_APPROVES
    refusal = take_off_refusal(row)
    if refusal is not None:
        preview["result_if_run"] = "refused"
        preview["note"] = refusal
    return preview


def _card_target(preview: Mapping[str, Any]) -> Any:
    """The id of the target on the approval card (:func:`_preview`)."""
    return preview["target"]["id"]


def _platform_admin_approves(card: dict[str, Any]) -> str | None:
    """Every take-off needs a Platform Admin to approve it, whatever its card says."""
    del card
    return ONLY_PLATFORM_ADMIN_APPROVES


#: What both operations are, for the rows of ``endpoint_descriptor``.
_SHARED: Final[dict[str, Any]] = {
    "product": "targets",
    "version": "1.x",
    "impl_id": "targets-registry",
    "group_key": _GROUP_KEY,
    "when_to_use": _GROUP_WHEN_TO_USE,
    "response_schema": _RESPONSE_SCHEMA,
    "tags": ["targets", "write", "registry", "high-risk"],
    "safety_level": "destructive",
    "requires_approval": True,
}

#: The marks both operations have. Each register call adds ``turns_off_safeguard``.
_SHARED_MARKS: Final[dict[str, Any]] = {
    "effect": "change",
    "hard_to_undo": None,
    "changes_rights": True,
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "interrupts_service": False,
    "credential": "none",
    "caller_address": False,
}


async def register_targets_high_risk_operations(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert the two operations into ``endpoint_descriptor``. Safe to run twice.

    Both use the ``registry`` group of ``targets.*``.
    """
    await register_typed_operation(
        op_id=TARGETS_MARK_HIGH_RISK_OP_ID,
        handler=targets_mark_high_risk,
        parameter_schema=_MARK_PARAMETER_SCHEMA,
        summary="Mark one target of your tenant as high risk, by its id.",
        description=(
            "Store the high risk mark on one target of your tenant, named by its "
            "UUID. After it, a call on the target that changes rights, or that "
            "stores or makes a credential, needs an Admin. Needs `tenant_admin`; "
            "each call needs a preview first and waits for an Admin's approval."
        ),
        llm_instructions=_MARK_LLM_INSTRUCTIONS,
        turns_off_safeguard=False,
        level_reason=(
            "It decides who must approve calls on the target, so an Admin approves each call."
        ),
        embedding_service=embedding_service,
        **_SHARED_MARKS,
        **_SHARED,
    )
    await register_typed_operation(
        op_id=TARGETS_UNMARK_HIGH_RISK_OP_ID,
        handler=targets_unmark_high_risk,
        parameter_schema=_UNMARK_PARAMETER_SCHEMA,
        summary="Take the high risk mark off one target of your tenant, by its id.",
        description=(
            "Take the high risk mark off one target of your tenant, named by its "
            "UUID, with a written reason. Only a Platform Admin may ask, and only "
            "a Platform Admin approves. MEHO refuses it for one of its own "
            "components and for a Keycloak target."
        ),
        llm_instructions=_UNMARK_LLM_INSTRUCTIONS,
        turns_off_safeguard=True,
        level_reason="It takes a safeguard off a target, so a Platform Admin approves each call.",
        embedding_service=embedding_service,
        **_SHARED_MARKS,
        **_SHARED,
    )


register_typed_op_registrar(register_targets_high_risk_operations)
for _op_id, _builder in (
    (TARGETS_MARK_HIGH_RISK_OP_ID, build_mark_high_risk_preview),
    (TARGETS_UNMARK_HIGH_RISK_OP_ID, build_unmark_high_risk_preview),
):
    # A destructive call waits only with a preview that says what else is affected.
    register_preview_builder(_op_id, _builder, blast_radius=True)
    # An approved call runs only on the target the approver saw.
    register_state_pin(_op_id, STATE_KEY)
    register_park_check(_op_id, _before_wait_check)
    # The audit rows of the request name the target of its card.
    register_card_target(_op_id, _card_target)
# The set: a person below the Admin role is refused. The one approve rule
# decides who approves, at the level of the call.
register_role_floor(TARGETS_MARK_HIGH_RISK_OP_ID, TenantRole.TENANT_ADMIN)
# The take-off: the same floor. A person must also be a Platform Admin to ask.
register_role_floor(TARGETS_UNMARK_HIGH_RISK_OP_ID, TenantRole.TENANT_ADMIN)
register_requester_check(TARGETS_UNMARK_HIGH_RISK_OP_ID, unmark_requester_refusal)
register_params_check(TARGETS_UNMARK_HIGH_RISK_OP_ID, _unmark_params_problem)
# A change of rights: only an admin approves it, in the web console. The
# check below then lets only a Platform Admin through.
register_rights_change_op(TARGETS_UNMARK_HIGH_RISK_OP_ID)
register_platform_admin_approves(TARGETS_UNMARK_HIGH_RISK_OP_ID, _platform_admin_approves)
