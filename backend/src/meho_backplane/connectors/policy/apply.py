# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``policy.apply`` operation: import a whole policy file.

``meho policy import`` and ``POST /api/v1/policy/import`` plan the file
and then call this operation. The call waits for approval with the plan
on the approval card (:func:`build_policy_apply_preview`): the file's
SHA-256 and the SHA-256 of the stored policy it was planned against
(``based_on``). Nothing changes yet.

An import is a change of rights:

* every call waits, also an admin's own call in the web console: the
  operation is ``dangerous`` and always waits, a person approves each
  call, and no standing grant and no run approval covers it;
* every request carries the rights-change mark, so only an admin approves
  it, and only with a click in the web console; the admin may be the
  person who asked;
* only a platform admin approves an import for the whole install
  (:func:`install_import_approver_refusal`). Any other click is refused
  before the approval is stored, and the request keeps waiting;
* a person needs the ``tenant_admin`` role to ask;
* only a person asks (no agent, service login or hosted agent run), and
  only a platform admin asks for ``scope: install``
  (:func:`policy_apply_requester_refusal`). The policy gate checks this on
  every path (``call_operation``, the REST dispatch route, the CLI), before
  the plan is built. The approval card shows who asked
  (:func:`record_policy_apply_requester`); the run checks MEHO's own
  record of who asked again.

When it runs it plans again
(:func:`~meho_backplane.policy.service.apply_policy`). When the stored
policy changed after the plan, it writes nothing and says so. The
install's policy (``scope: install``) is imported only when a platform
admin approves it. The install's file may hold the outer limit
(``limits``, :mod:`~meho_backplane.policy.limits`), and a tenant's file
the personal agent rules (``agents``,
:mod:`~meho_backplane.policy.agent_rules`).

The operation is registered on every install, like ``policy.classify``.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import PrincipalKind, is_human_principal
from meho_backplane.connectors.policy.apply_card import PLANNED_WITH_INSTALL_KEY, with_short_lists
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations._preview import approved_preview
from meho_backplane.operations.approval_queue import load_approve_policy
from meho_backplane.operations.secondary_target_policy import (
    approved_requester_sub,
    approved_requester_subject,
)
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.document import MAX_POLICY_BYTES, canonical_sha256
from meho_backplane.policy.service import (
    POLICY_CHANGED,
    apply_policy,
    build_plan,
    install_limits_sha256,
    limits_sha256_of,
)

if TYPE_CHECKING:
    import uuid

    from meho_backplane.auth.operator import Operator
    from meho_backplane.operations._preview import PreviewContext
    from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = [
    "IMPORT_NEEDS_APPROVAL",
    "INSTALL_POLICY_CHANGED",
    "POLICY_APPLY_OP_ID",
    "build_policy_apply_preview",
    "import_named_refusal",
    "import_refusal",
    "import_refusal_with",
    "install_import_approver_refusal",
    "policy_apply",
    "policy_apply_requester_refusal",
    "record_policy_apply_requester",
    "register_policy_apply_operation",
]

#: The op id of a policy file import.
POLICY_APPLY_OP_ID: Final[str] = "policy.apply"

#: Why an install-wide import did not run.
INSTALL_NEEDS_PLATFORM_ADMIN: Final[str] = (
    "The install's policy changes only when a platform admin approves it."
)

#: Why a click on Approve was refused: an install-wide import, and the
#: person who clicked is not a platform admin.
INSTALL_APPROVE_NEEDS_PLATFORM_ADMIN: Final[str] = (
    "This import changes the policy of the whole install. Only a platform admin may "
    "approve it. MEHO stored no approval, and the request still waits: ask a platform "
    "admin to approve it."
)

#: Why nobody approves an import and it does not wait: its card holds no plan.
NO_PLAN_NOBODY_APPROVES: Final[str] = (
    "This import has no plan, so it cannot run, and nobody can approve it. Send the import again."
)

#: Why nobody approves an import and it does not wait: the file does not match the call's hash.
FILE_HASH_DIFFERS: Final[str] = (
    "The file does not match its SHA-256 (file_sha256), so the import cannot run, and "
    "nobody can approve it. Send the import again."
)

#: Why nobody approves an import and the run refuses it: the plan of now is not the card's.
PLAN_NOT_THE_SAME: Final[str] = (
    "The import would do something else now than the card shows, so nobody can approve "
    "it. Make a new request."
)

#: Why nobody approves an import and it does not wait: its plan has mistakes.
PLAN_HAS_MISTAKES: Final[str] = (
    "The policy file has mistakes, so the import cannot run, and nobody can approve "
    "it. Fix the file and send the import again. The mistakes:"
)

#: Why an import was refused: an agent, a service login or a hosted agent run asked.
IMPORT_NEEDS_PERSON: Final[str] = (
    "Only a person can ask for a policy import. Use `meho policy import` or "
    "POST /api/v1/policy/import with your own login."
)

#: Why an install-wide import was refused: the person who asked is not a platform admin.
INSTALL_ASK_NEEDS_PLATFORM_ADMIN: Final[str] = (
    "Only a platform admin can ask to import the install's policy."
)

#: Why an import did not run: it was not approved, and no admin ran it in the web console.
IMPORT_NEEDS_APPROVAL: Final[str] = (
    "A policy import waits until an admin approves it in the web console. Run the import again."
)

#: Why an approved tenant import did not run: the install's limits or
#: classifications changed while the request waited.
INSTALL_POLICY_CHANGED: Final[str] = (
    "The install's policy changed since this request was planned. Ask again."
)

_SHA256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}

PARAMETER_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["scope", "file", "file_sha256", "based_on"],
    "properties": {
        "scope": {
            "type": "string",
            "enum": ["tenant", "install"],
            "description": "tenant: your tenant's policy. install: the whole install's policy.",
        },
        "file": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_POLICY_BYTES,
            "description": "The whole policy file (policy: v1), as text.",
        },
        "file_sha256": {**_SHA256, "description": "The SHA-256 of the file."},
        "based_on": {
            **_SHA256,
            "description": (
                "The SHA-256 of the stored policy the import was planned against, from "
                "the preview (POST /api/v1/policy/import?preview=true)."
            ),
        },
    },
    "examples": [
        {
            "scope": "tenant",
            "file": "policy: v1\nclassifications: []\n",
            "file_sha256": "<sha256-of-the-file>",
            "based_on": "<sha256-from-the-preview>",
        }
    ],
}

RESPONSE_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "properties": {
        "scope": {"type": "string", "description": "tenant or install."},
        "applied": {"type": "boolean", "description": "False when the file changed nothing."},
        "message": {"type": "string", "description": "What happened, in one sentence."},
        "revision_id": {
            "type": ["string", "null"],
            "description": "The id of the new entry in `meho policy history`.",
        },
        "summary": {
            "type": "object",
            "description": "How many entries were added, changed and removed.",
        },
    },
    "required": ["scope", "applied", "message", "revision_id"],
}

_GROUP_KEY = "policy-file"
_GROUP_WHEN_TO_USE = (
    "Import a whole policy file (policy: v1): the categories and classifications of "
    "your tenant, or of the whole install. An import is a change of rights: a call "
    "with a token waits until an admin approves it in the web console. Use "
    "`meho policy import` to plan it first."
)

_DESCRIPTION = (
    "Replace the whole policy of your tenant (or of the install) with a policy file. "
    "A change of rights: a call with a token waits until an admin approves it in the web "
    "console, then checks that the stored policy did not change since the plan."
)

_LLM_INSTRUCTIONS: Final[dict[str, Any]] = {
    "when_to_call": (
        "An admin wants to import a policy file. Prefer `meho policy import FILE` or "
        "POST /api/v1/policy/import: they plan the file and fill file_sha256 and based_on."
    ),
    "preconditions": (
        "Needs the tenant_admin role. A call with a token waits for approval; an admin "
        "approves it in the web console, and may be the person who asked. scope install "
        "needs a platform admin to approve."
    ),
    "output_shape": "{'scope', 'applied', 'message', 'revision_id', 'summary'}",
    "next_step": (
        "Ask an admin to approve the request in the web console; then `meho policy history`."
    ),
}


def policy_apply_requester_refusal(operator: Operator, params: dict[str, Any]) -> str | None:
    """Why *operator* may not ask for this import, or ``None`` when it may.

    The policy gate runs it on every path, before the call waits and before
    its plan is built (``register_requester_check``).
    """
    if not is_human_principal(operator) or resolve_actor_sub() is not None:
        return IMPORT_NEEDS_PERSON
    if params.get("scope") == "install" and not operator.platform_admin:
        return INSTALL_ASK_NEEDS_PLATFORM_ADMIN
    return None


def install_import_approver_refusal(card: dict[str, Any]) -> str | None:
    """Why only a platform admin approves the request of *card*, or ``None``.

    The run of an install-wide import needs a platform admin as the person
    who clicked, so a click by anyone else is refused before the approval is
    stored (``register_platform_admin_approves``). The card holds the scope
    the import was planned for. The run checks the person who clicked again
    (:func:`policy_apply`).
    """
    if card.get("scope") == "install":
        return INSTALL_APPROVE_NEEDS_PLATFORM_ADMIN
    return None


def plan_as_text(plan: dict[str, Any]) -> str:
    """What a plan does (its diff, mistakes and no-change part) as text, with every list sorted."""

    def _sorted(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: _sorted(item) for key, item in value.items()}
        if isinstance(value, list):
            return sorted((_sorted(i) for i in value), key=lambda i: json.dumps(i, sort_keys=True))
        return value

    parts = {k: plan.get(k) for k in ("diff", "mistakes", "no_change")}
    parts = json.loads(json.dumps(parts, default=str))
    return json.dumps(_sorted(parts), sort_keys=True)


async def import_refusal(
    card: dict[str, Any], params: dict[str, Any], tenant_id: uuid.UUID, stored: bool
) -> str | None:
    """Why the import of *params* with this approval card cannot run now, or ``None``.

    The one answer to "can this import run?", with what the run checks before
    its first change. Three callers: the dispatcher before the import waits,
    every approve click, and ``preview_operation``
    (``register_nobody_approves``). The run does not call it: it calls
    :func:`import_named_refusal` first, then ``apply_policy`` compares the
    one plan it saves with the card, under the policy lock (*check_plan*).
    A stored policy that changed after the plan depends on the moment: it
    can still turn up at the run.
    First the named checks (:func:`import_named_refusal`), then, for a
    *stored* card (the click), the plan made now must equal the card's plan.
    """
    refusal = await import_named_refusal(card, params, tenant_id)
    if refusal is not None or not stored:
        return refusal
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session,
            scope=card["scope"],
            tenant_id=tenant_id,
            content=str(params.get("file", "")).encode("utf-8"),
            custom_policy=True,
        )
    return _not_the_card(vars(plan), card)


async def import_named_refusal(
    card: dict[str, Any], params: dict[str, Any], tenant_id: uuid.UUID
) -> str | None:
    """The named checks of :func:`import_refusal`, without the compare of the plan."""
    policy = await load_approve_policy(tenant_id)
    return import_refusal_with(card, params, policy.install, policy.tenant)


def import_refusal_with(
    card: dict[str, Any], params: dict[str, Any], install: Any, tenant: Any
) -> str | None:
    """The named checks of :func:`import_refusal`, with stored policies the caller read.

    *install* and *tenant* are the stored policy files of the install and of
    the request's tenant, as
    :func:`~meho_backplane.operations.approval_queue.load_approve_policy`
    reads them. The approvals list reads them once for the whole page, so
    it says which imports are out of date without a read per row. Reads
    nothing.
    """
    if "scope" not in card:
        return NO_PLAN_NOBODY_APPROVES
    if card.get("mistakes"):
        return f"{PLAN_HAS_MISTAKES} {' '.join(map(str, card['mistakes']))}"
    if card.get("file_sha256") != params.get("file_sha256"):
        return FILE_HASH_DIFFERS
    stored = install if card["scope"] == "install" else tenant
    if params.get("based_on") != canonical_sha256(stored):
        return POLICY_CHANGED
    # The key decides, not its value: an empty hash differs from the install's.
    if PLANNED_WITH_INSTALL_KEY in card and card[PLANNED_WITH_INSTALL_KEY] != limits_sha256_of(
        install
    ):
        return INSTALL_POLICY_CHANGED
    return None


async def record_policy_apply_requester(ctx: PreviewContext) -> dict[str, Any]:
    """Who asked, shown on the approval card; the run reads MEHO's own record instead."""
    operator = ctx.operator
    return {
        "requester": {
            "sub": operator.sub,
            "principal_kind": operator.principal_kind.value,
            "platform_admin": operator.platform_admin,
            "act": resolve_actor_sub(),
        }
    }


def _console_run_refusal(operator: Operator, params: dict[str, Any]) -> str | None:
    """Why a run by the person who asked writes nothing, or ``None`` for an admin in the console."""
    if not (operator.web_session and operator.may_approve_rights_change()):
        return IMPORT_NEEDS_APPROVAL
    return policy_apply_requester_refusal(operator, params)


def _requester_refusal_at_run(scope: str) -> str | None:
    """Check the card's record of who asked again; no record is a refusal."""
    requester = approved_requester_subject()
    if (
        requester is None
        or requester.get("principal_kind") != PrincipalKind.USER.value
        or requester.get("act") is not None
    ):
        return IMPORT_NEEDS_PERSON
    if scope == "install" and requester.get("platform_admin") is not True:
        return INSTALL_ASK_NEEDS_PLATFORM_ADMIN
    return None


async def policy_apply(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Import the file in *params* for the operator's tenant, or for the install.

    Op-id: ``policy.apply``. Targetless. The tenant comes from *operator*,
    never from *params*.

    It runs after an approval. The policy gate makes every call wait, also
    an admin's own call in the web console. A run by the person who asked
    (the admin approved their own request, or a re-run of a failed approved
    request) writes only for an admin in the web console. Any other run
    writes nothing. After an approval, the person who asked is checked again
    from the request: a person, and for ``scope: install`` a platform admin.
    The admin who approves may be the person who asked.
    """
    card = approved_preview(POLICY_APPLY_OP_ID)
    refusal = None if card is None else await import_named_refusal(card, params, operator.tenant_id)
    if refusal is not None:
        raise ValueError(refusal)
    scope = params["scope"]
    importer = approved_requester_sub()
    if importer is None or importer == operator.sub:
        importer = operator.sub
        refusal = _console_run_refusal(operator, params)
    else:
        refusal = _requester_refusal_at_run(scope)
    if refusal is not None:
        raise ValueError(refusal)
    if scope == "install" and not operator.platform_admin:
        raise ValueError(INSTALL_NEEDS_PLATFORM_ADMIN)
    async with get_sessionmaker()() as session, session.begin():
        return await apply_policy(
            session,
            scope=scope,
            tenant_id=operator.tenant_id,
            content=str(params["file"]).encode("utf-8"),
            expected_sha256=params["file_sha256"],
            based_on=params["based_on"],
            imported_by=importer,
            approved_by=operator.sub,
            custom_policy=True,
            check_plan=None if card is None else lambda now: _not_the_card(now, card),
        )


def _not_the_card(plan: dict[str, Any], card: dict[str, Any]) -> str | None:
    return None if plan_as_text(plan) == plan_as_text(card) else PLAN_NOT_THE_SAME


async def build_policy_apply_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """The plan on the approval card: what the file adds, changes and removes.

    The stored card of a tenant import also holds the hash of the install's
    limits and classifications it was planned with
    (:data:`~meho_backplane.connectors.policy.apply_card.PLANNED_WITH_INSTALL_KEY`);
    the run compares it with the install's stored policy. ``preview_operation``
    gives no such hash, and no view of the stored card shows it.
    ``preview_operation`` gives each role's list of
    ``runs_at_once`` in the short form
    (:func:`~meho_backplane.connectors.policy.apply_card.with_short_lists`),
    also to a person. Builds no plan for a caller who may not ask for the
    import.
    """
    params = ctx.params
    refusal = policy_apply_requester_refusal(ctx.operator, params)
    if refusal is not None:
        raise ValueError(refusal)
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session,
            scope=params["scope"],
            tenant_id=ctx.operator.tenant_id,
            content=str(params["file"]).encode("utf-8"),
            custom_policy=True,
        )
        record_install = plan.scope == "tenant" and not ctx.agent_preview
        install_sha = await install_limits_sha256(session) if record_install else None
    card: dict[str, Any] = {
        "scope": plan.scope,
        "file_sha256": plan.file_sha256,
        "based_on": plan.based_on,
        "planned_against_current": plan.based_on == params.get("based_on"),
        "mistakes": plan.mistakes,
        "warnings": plan.warnings,
        "no_change": plan.no_change,
        "diff": plan.diff,
    }
    if record_install:
        card[PLANNED_WITH_INSTALL_KEY] = install_sha
    return with_short_lists(card) if ctx.agent_preview else card


async def register_policy_apply_operation(
    *,
    embedding_service: EmbeddingService | None = None,
) -> None:
    """Upsert the ``policy.apply`` typed op."""
    await register_typed_operation(
        product="policy",
        version="1.x",
        impl_id="policy-registry",
        op_id=POLICY_APPLY_OP_ID,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=True,
        interrupts_service=False,
        credential="none",
        caller_address=False,
        handler=policy_apply,
        group_key=_GROUP_KEY,
        when_to_use=_GROUP_WHEN_TO_USE,
        summary="Import a whole policy file.",
        description=_DESCRIPTION,
        parameter_schema=PARAMETER_SCHEMA,
        response_schema=RESPONSE_SCHEMA,
        tags=["policy", "write", "rights"],
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="overwrites",
        changes_rights=True,
        llm_instructions=_LLM_INSTRUCTIONS,
        embedding_service=embedding_service,
    )
