# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``policy.classify`` operation: change one classification entry of a tenant.

A classification entry gives connectors, operation groups or operations
(matched by pattern) a category or labels. An entry can also hold the
"always wait" mark of an older release: it decides nothing, a new one is
refused, and this operation can take it off. A category and labels are
stored as data: who may approve a call comes from the one approve rule and
the entries under ``approvals`` of the policy file. MEHO treats every such
change as a change of rights:

* every call waits, also an admin's own call in the web console: the
  operation is ``dangerous`` and always waits
  for approval, and a person approves each call: no standing grant and no
  run approval covers it (:func:`~meho_backplane.op_classes.declare_per_call_approval`);
* every request carries the rights-change mark
  (:func:`~meho_backplane.operations.grant_approval.register_rights_change_op`),
  so only an admin of the tenant approves it, and only with a click in the
  web console; the admin may be the person who asked;
* a person needs the ``tenant_admin`` role to ask
  (:func:`~meho_backplane.operations.role_floors.register_role_floor`).

* only a person asks (no agent, service login or hosted agent run):
  :func:`policy_classify_requester_refusal`. The policy gate checks this
  on every path, the approval card shows who asked
  (:func:`~meho_backplane.connectors.policy.apply.record_policy_apply_requester`),
  and the run checks MEHO's own record of who asked again. A run without
  an approval changes nothing.

The approval card shows how many operations the entry matches now, the
first of them, and that a pattern also matches operations added later
(:func:`build_policy_classify_preview`).

The change runs after that approval. It is checked again when it runs
(:func:`~meho_backplane.policy.store.set_classification`): an unknown
category, or two entries of the same level that would give one operation
different categories, refuse it and nothing is written.

The operation is registered on every install.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import PrincipalKind, is_human_principal
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations.secondary_target_policy import (
    approved_requester_sub,
    approved_requester_subject,
)
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.bulk import (
    ClassificationPreview,
    edit_from_params,
    params_of,
    preview_classification_edit,
)
from meho_backplane.policy.classification import has_wildcard
from meho_backplane.policy.store import (
    ALWAYS_WAIT_FIELD_TEXT,
    ClassificationEdit,
    set_classification,
)

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.operations._preview import PreviewContext
    from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = [
    "CARD_FIRST_MATCHES",
    "CLASSIFY_NEEDS_APPROVAL",
    "CLASSIFY_NEEDS_PERSON",
    "GROUP_KEY",
    "GROUP_WHEN_TO_USE",
    "PARAMETER_SCHEMA",
    "POLICY_CLASSIFY_OP_ID",
    "POLICY_REGISTRY_CONNECTOR_ID",
    "build_policy_classify_preview",
    "classify_card",
    "policy_classify",
    "policy_classify_requester_refusal",
    "register_policy_classify_operation",
]

#: Wire connector id of MEHO's own policy operations.
POLICY_REGISTRY_CONNECTOR_ID: Final[str] = "policy-registry-1.x"

#: The op id of a classification change.
POLICY_CLASSIFY_OP_ID: Final[str] = "policy.classify"

#: Why a classification change was refused: an agent, a service login or a hosted agent run asked.
CLASSIFY_NEEDS_PERSON: Final[str] = (
    "Only a person can ask for a classification change. Use the console, "
    "`meho connector classify` or the REST API with your own login."
)

#: Why a classification change did not run: no admin approved it in the console.
CLASSIFY_NEEDS_APPROVAL: Final[str] = (
    "A classification change waits until an admin approves it in the web console. "
    "Ask for the change again."
)

#: How many matched operations the approval card names; it counts the rest.
CARD_FIRST_MATCHES: Final[int] = 20

_LATER_OPERATIONS: Final[str] = (
    "The entry also matches operations that are added later, for example by a new "
    "connector version, without a new approval."
)

_PATTERN_HINT = "`*` is any text, `?` is one character, no wildcard is an exact match."

PARAMETER_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["match"],
    "properties": {
        "match": {
            "type": "object",
            "description": (
                "What the entry classifies. Give at least one field; every field you "
                "give must match. An operation entry beats a group entry, which beats a "
                "connector entry."
            ),
            "additionalProperties": False,
            "minProperties": 1,
            "properties": {
                "connector": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": f"Connector id pattern, for example vault-1.x. {_PATTERN_HINT}",
                },
                "group": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": f"Operation group key pattern. {_PATTERN_HINT}",
                },
                "op": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": f"Operation id pattern. {_PATTERN_HINT}",
                },
            },
        },
        "category": {
            "type": "string",
            "pattern": "^[a-z][a-z0-9_-]{0,62}$",
            "description": "A category of the taxonomy, for example network or storage.",
        },
        "labels": {
            "type": "object",
            "maxProperties": 32,
            "description": (
                "Free key=value text. Replaces the labels of this entry. Kept apart from "
                "the operation's tags."
            ),
            "additionalProperties": {
                "type": "string",
                "minLength": 1,
                "maxLength": 255,
                "description": "The value of one label.",
            },
        },
        "always_wait": {"type": "boolean", "description": ALWAYS_WAIT_FIELD_TEXT},
    },
    "examples": [
        {
            "match": {"connector": "<connector-id>", "group": "<group-key>"},
            "category": "network",
            "labels": {"team": "<team-name>"},
        },
        {"match": {"op": "<op-id-pattern>"}, "category": "storage"},
    ],
}

RESPONSE_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "properties": {
        "scope": {"type": "string", "description": "Always tenant: the change is for your tenant."},
        "rule_ref": {
            "type": "string",
            "description": "Where the entry is now, for example tenant:classifications[0].",
        },
        "entry": {"type": "object", "description": "The stored entry after the change."},
        "matched_operations": {
            "type": "integer",
            "description": "How many operations your tenant can see that the entry matches.",
        },
    },
    "required": ["scope", "rule_ref", "entry", "matched_operations"],
}

GROUP_KEY = "policy"
GROUP_WHEN_TO_USE = (
    "Change how MEHO classifies operations for your tenant: the category and free "
    "labels of connectors, operation groups and operations. "
    "A category and labels are stored as data: who may approve a call comes from the "
    "one approve rule and the entries under approvals of the policy file. "
    "MEHO treats every change here as a change of rights: "
    "a call with a token waits until a tenant admin approves it in the web console. "
    "Run the dry run first."
)

_DESCRIPTION = (
    "Set the category or labels of one classification entry of "
    "your tenant, matched by connector, group or operation pattern. A change of "
    "rights: a call with a token waits until a tenant admin approves it in the web console. "
    "It makes no call wait."
)

_LLM_INSTRUCTIONS: Final[dict[str, Any]] = {
    "when_to_call": (
        "A tenant admin wants connectors, groups or operations in a category (for "
        "example network) or wants labels on them. Do not call it to make an "
        "operation wait: a category, labels and the stored always-wait mark decide "
        "nothing. For that, name the operation in the part approvals.operations of "
        "the policy file, or raise its level."
    ),
    "preconditions": (
        "Needs the tenant_admin role. A call with a token waits for approval: a tenant "
        "admin approves it in the web console, and may be the person who asked. The "
        "category must be in the taxonomy."
    ),
    "output_shape": "{'scope', 'rule_ref', 'entry', 'matched_operations'}",
    "next_step": (
        "Ask a tenant admin to approve the request in the web console. After the approval, "
        "search_operations and the call contract show the new values."
    ),
}


async def policy_classify(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """Store one classification entry of the operator's tenant.

    Op-id: ``policy.classify``. Targetless. The tenant comes from
    *operator*, never from *params*.

    It runs after an approval. The policy gate makes every call wait, also
    an admin's own call in the web console. A run by the person who asked
    (the admin approved their own request, or a re-run of a failed approved
    request) writes only for an admin in the web console. Any other run
    writes nothing. After an approval, the card's record of who asked is
    checked again: it must be a person.
    """
    requester = approved_requester_sub()
    if requester is None or requester == operator.sub:
        if not (operator.web_session and operator.may_approve_rights_change()):
            raise ValueError(CLASSIFY_NEEDS_APPROVAL)
        refusal = policy_classify_requester_refusal(operator, params)
    else:
        refusal = _requester_refusal_at_run()
    if refusal is not None:
        raise ValueError(CLASSIFY_NEEDS_PERSON)
    edit = ClassificationEdit(
        match=params["match"],
        category=params.get("category"),
        labels=params.get("labels"),
        always_wait=params.get("always_wait"),
    )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        result = await set_classification(
            session, tenant_id=operator.tenant_id, set_by_sub=operator.sub, edit=edit
        )
    return {"scope": "tenant", **result}


def policy_classify_requester_refusal(operator: Operator, params: dict[str, Any]) -> str | None:
    """Why *operator* may not ask for a classification change, or ``None`` when it may.

    The policy gate runs it on every path, before the call waits and before
    the approval card is built (``register_requester_check``).
    """
    del params  # every classification change has the same rule
    if not is_human_principal(operator) or resolve_actor_sub() is not None:
        return CLASSIFY_NEEDS_PERSON
    return None


def _requester_refusal_at_run() -> str | None:
    """Check the card's record of who asked again; no record is a refusal."""
    requester = approved_requester_subject()
    if (
        requester is None
        or requester.get("principal_kind") != PrincipalKind.USER.value
        or requester.get("act") is not None
    ):
        return CLASSIFY_NEEDS_PERSON
    return None


def _matches_only_today(match: dict[str, str]) -> bool:
    """True when *match* names one operation of one connector, with no wildcard."""
    return (
        "connector" in match
        and "op" in match
        and not any(has_wildcard(value) for value in match.values())
    )


def classify_card(preview: ClassificationPreview, params: dict[str, Any]) -> dict[str, Any]:
    """The approval card of a classification change: the edit and what it matches now.

    Names at most :data:`CARD_FIRST_MATCHES` operations and counts the
    rest. Says when the entry also matches operations added later.
    """
    names = [f"{row.connector_id}: {row.op_id}" for row in preview.operations]
    card: dict[str, Any] = {
        **params_of(edit_from_params(params)),
        "matches_now": len(names),
        "changes_now": sum(1 for row in preview.operations if row.changes),
        "first_matches": names[:CARD_FIRST_MATCHES],
    }
    if len(names) > CARD_FIRST_MATCHES:
        card["and_more"] = f"and {len(names) - CARD_FIRST_MATCHES} more"
    if not _matches_only_today(preview.match):
        card["later_operations"] = _LATER_OPERATIONS
    return card


async def build_policy_classify_preview(ctx: PreviewContext) -> dict[str, Any]:
    """The approval card: the edit, the operations it matches now, and later ones.

    Stored on the request when it is made. Builds nothing for a caller who
    may not ask for the change.
    """
    refusal = policy_classify_requester_refusal(ctx.operator, ctx.params)
    if refusal is not None:
        raise ValueError(refusal)
    edit = edit_from_params(ctx.params)
    preview = await preview_classification_edit(ctx.operator, edit)
    return classify_card(preview, ctx.params)


async def register_policy_classify_operation(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert the ``policy.classify`` typed op."""
    await register_typed_operation(
        product="policy",
        version="1.x",
        impl_id="policy-registry",
        op_id=POLICY_CLASSIFY_OP_ID,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=True,
        interrupts_service=False,
        credential="none",
        caller_address=False,
        handler=policy_classify,
        group_key=GROUP_KEY,
        when_to_use=GROUP_WHEN_TO_USE,
        summary="Set the category or labels of a classification entry.",
        description=_DESCRIPTION,
        parameter_schema=PARAMETER_SCHEMA,
        response_schema=RESPONSE_SCHEMA,
        tags=["policy", "write", "rights"],
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions=_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
