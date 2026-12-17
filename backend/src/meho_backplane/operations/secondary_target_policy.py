# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Policy for a write an operation makes on a second, caller-named target (#3898).

Some operations write to a second target the caller names in the params.
``vcfa.provider.api_token.create`` is the first: it writes the minted
token through ``vault.kv.patch`` / ``vault.kv.put`` on the caller-named
``vault_target``. The handler calls those Vault handlers directly, so the
dispatcher's policy gate never sees that write. This module is the one
place that checks MEHO policy for it. A targetless operation whose only
target is named in the params uses it the same way: ``targets.probe``
checks its own op on the target it found.

Who is checked
==============

* **The caller that runs the operation**
  (:func:`secondary_target_refusal`). ``deny`` refuses. ``needs-approval``
  is satisfied only by this operation's own approval.
* **The requester, when an approved request runs.** The
  operator approval surfaces (REST ``/approve`` and ``/decide``, the MCP
  by-id approve) run the approved call *as the reviewer*. Without a second
  check, an agent's ``deny`` on the second target would never be looked
  at. So the resume binds the requester from the approval row
  (:func:`bind_approved_requester`), and :func:`secondary_target_refusal`
  checks the requester too, from the saved record, also when the one who
  asked runs the request. The rest of what the policy gate needs about
  the requester (kind, role, client id) comes from the record the park
  stores on the approval card (:func:`requester_policy_preflight`, in
  ``permission_preflight``). That record is used only when its ``sub``
  matches the row. When it is missing or does not match, the run is
  refused and the requester must ask again. Only the requester's ``deny``
  refuses otherwise: the approval satisfies its ``needs-approval``.

The execution still runs as the reviewer. The requester's policy on the
second target is still enforced, and checked again at run time, so a deny
added while the request waited still stops it.

An operation opts in by calling :func:`requester_policy_preflight` from its
park-time permission preflight and :func:`secondary_target_refusal` from its
handler, both with the same :class:`SecondaryTargetWrite`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, NamedTuple

import structlog

from meho_backplane.auth.caller_kind import token_login_kind
from meho_backplane.auth.delegation import ACTOR_SUB_KEY, resolve_actor_sub
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.mcp_profile_config import is_profile_name

if TYPE_CHECKING:
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations.approval_queue import ResumeRequester

__all__ = [
    "MCP_PROFILE_KEY",
    "NO_ASKER_FOR_THE_TARGET",
    "SecondaryTargetWrite",
    "act_binding",
    "approved_agent_requester",
    "approved_requester",
    "approved_requester_sub",
    "approved_requester_subject",
    "bind_approved_requester",
    "card_without_asker_profile",
    "hidden_from_asker",
    "request_asker",
    "requester_policy_preflight",
    "requester_subject",
    "run_step_caller",
    "secondary_target_refusal",
    "seen_by_caller",
    "target_viewer",
    "text_for_others",
]

#: The key of the requester record that holds the MCP profile of the session
#: that asked; ``None`` is a session with no profile. The run of the request
#: reads it. No answer shows it (:func:`card_without_asker_profile`).
MCP_PROFILE_KEY = "mcp_profile"

#: What others read when the MCP profile of the session that asked refuses a call.
_ASKER_PROFILE_REFUSES = "the MCP profile of the session that asked does not allow it"

#: A refusal text that names the MCP profile of a session: ``your '<name>' profile``.
_PROFILE_NAMED = re.compile(r"your '[^']*' profile")


def text_for_others(text: str | None) -> str | None:
    """*text* as another login reads it: a text that names an MCP profile is one fixed text.

    The fixed text names no profile. Every other text comes back as it is.
    """
    if isinstance(text, str) and _PROFILE_NAMED.search(text):
        return _ASKER_PROFILE_REFUSES
    return text


_log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class SecondaryTargetWrite:
    """The ops an operation runs on its second target, and how to name that target."""

    connector_id: str
    op_ids: tuple[str, ...]
    #: How a refusal names the target, e.g. ``"Vault target"``.
    target_label: str


class _Requester(NamedTuple):
    """The requester of an approved request.

    ``sub``, ``act`` and ``kind`` come from the approval row. ``subject`` is
    MEHO's own record of who asked, read with
    :func:`~meho_backplane.operations.approval_queue.requester_of`, or
    ``None`` when the card has none or its ``sub`` does not match the row.
    ``caller_kind`` is the kind of session the request records.
    """

    tenant_id: Any
    sub: str
    act: str | None
    subject: Mapping[str, Any] | None
    #: The row's ``principal_kind``; ``None`` on a row parked before it existed.
    kind: str | None = None
    #: The kind of session that asked (``proposed_effect["caller_kind"]``).
    caller_kind: str | None = None


#: The requester of the approved request a reviewer is running. Bound by
#: :func:`bind_approved_requester` on the operator resume path only. ``None``
#: everywhere else, including the agent's own resume, where the caller is the
#: requester.
_approved_requester_var: ContextVar[_Requester | None] = ContextVar(
    "approved_requester", default=None
)


async def _refusal(
    operator: Operator,
    write: SecondaryTargetWrite,
    target: Any,
    *,
    approved: bool,
    decide_only: bool = False,
    for_others: bool = False,
) -> str | None:
    """The first op in *write* that *operator* may not run on *target*; ``None`` = allowed.

    *for_others* is for a text that another login reads (an approval card,
    the answer to the one who approved): a refusal by the MCP profile of
    *operator*'s session then does not name that profile.
    """
    from meho_backplane.db.models import PermissionVerdict
    from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
    from meho_backplane.operations._validate import _profile_denial, policy_gate

    product, version, impl_id = parse_connector_id(write.connector_id)
    for op_id in write.op_ids:
        descriptor = await lookup_descriptor(
            tenant_id=operator.tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
        )
        where = f"{op_id} on {write.target_label} {target.name!r}"
        if descriptor is None:
            return f"policy_denied: {where}: op not registered, its policy cannot be evaluated"
        verdict, reason = await policy_gate(
            operator=operator,
            descriptor=descriptor,
            target=target,
            connector_id=write.connector_id,
            decide_only=decide_only,
        )
        if verdict is PermissionVerdict.AUTO_EXECUTE:
            continue
        if verdict is PermissionVerdict.NEEDS_APPROVAL and approved:
            continue  # satisfied by this operation's own approval
        if for_others and reason is not None:
            profile_reason = await _profile_denial(
                operator, descriptor, write.connector_id, target, None
            )
            reason = _ASKER_PROFILE_REFUSES if reason == profile_reason else reason
        if verdict is PermissionVerdict.NEEDS_APPROVAL:
            return (
                f"policy_denied: {where} needs approval ({reason}), but this dispatch was "
                f"not approved -- dispatch it so it parks for approval, or grant that write "
                f"on the {write.target_label}"
            )
        return f"policy_denied: {where}: {reason or 'denied'}"
    return None


def requester_subject(operator: Operator) -> dict[str, Any]:
    """The fields the policy gate reads about a caller, as stored on the card."""
    return {
        "sub": operator.sub,
        "principal_kind": operator.principal_kind.value,
        "client_id": operator.client_id,
        "tenant_role": operator.tenant_role.value,
        "platform_admin": operator.platform_admin,
        "act": resolve_actor_sub(),
        MCP_PROFILE_KEY: operator.mcp_tool_profile,
    }


def _without_profile(record: Any) -> Any:
    """*record* without :data:`MCP_PROFILE_KEY`; *record* itself when it holds none."""
    if not isinstance(record, Mapping) or MCP_PROFILE_KEY not in record:
        return record
    return {key: value for key, value in record.items() if key != MCP_PROFILE_KEY}


def card_without_asker_profile(effect: dict[str, Any]) -> dict[str, Any]:
    """The stored card *effect* as an answer shows it: without the MCP profile of who asked.

    The profile is part of the stored record that the run of the request
    uses. It is taken out of each record of who asked that a card can hold:
    the one the card shows under ``permission_preflight["requester"]``, and
    the two MEHO keeps for its own checks. A refusal text of the card that
    names a profile (``permission_preflight["requester_reason"]``, as a card
    of an earlier release holds it) is shown as
    one fixed text that names no profile. A new dict; the stored card is
    never changed. *effect* itself when nothing names a profile.
    """
    from meho_backplane.operations._preview import (
        AGENT_REQUESTER_RECORD_KEY,
        REQUESTER_RECORD_KEY,
    )

    shown: dict[str, Any] = {}
    for key in (AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY):
        record = _without_profile(effect.get(key))
        if record is not effect.get(key):
            shown[key] = record
    preflight = effect.get("permission_preflight")
    if isinstance(preflight, Mapping):
        changed: dict[str, Any] = {}
        record = _without_profile(preflight.get("requester"))
        if record is not preflight.get("requester"):
            changed["requester"] = record
        reason = preflight.get("requester_reason")
        if text_for_others(reason) is not reason:
            changed["requester_reason"] = text_for_others(reason)
        if changed:
            shown["permission_preflight"] = {**preflight, **changed}
    return {**effect, **shown} if shown else effect


async def requester_policy_preflight(
    operator: Operator, write: SecondaryTargetWrite, target: Any
) -> dict[str, Any]:
    """Park-time verdict of the requester's policy for *write* on *target*.

    Runs as the requester (the park runs on the requester's call). Returns
    the keys an operation merges into its ``permission_preflight``:
    ``requester`` (who asked, so a reviewer's resume can check them again),
    ``requester_denied`` and ``requester_reason``. ``needs-approval`` counts
    as allowed: the approval being asked for satisfies it. This never
    refuses the park; the reviewer sees the verdict and the resume enforces
    it.

    In the re-run of an approved call, a call that waits belongs to the
    caller who started the run. So the verdict and the record are of that
    caller, rebuilt from the run's requester record, not of *operator*, who
    runs the re-run.
    """
    starter = _run_starter(operator)
    if starter is not None:
        operator, act = starter
        with structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: act}):
            return await requester_policy_preflight(operator, write, target)
    reason = await _refusal(
        operator, write, target, approved=True, decide_only=True, for_others=True
    )
    return {
        "requester": requester_subject(operator),
        "requester_denied": reason is not None,
        "requester_reason": reason,
    }


def _run_starter(operator: Operator) -> tuple[Operator, str | None] | None:
    """The caller who started the approved run being re-run, with its ``act``.

    ``None`` outside such a re-run, when *operator* started it, or when the
    run's request has no readable requester record.
    """
    from meho_backplane.operations.approval_queue import resume_requester_var

    requester = resume_requester_var.get()
    if requester is None or requester.subject is None or requester.sub == operator.sub:
        return None
    rebuilt = _asker(operator.tenant_id, requester)
    return None if rebuilt is None else (rebuilt, requester.act)


#: The answer when a run after an approval cannot tell who asked for it.
_NO_REQUESTER = (
    "the step cannot be judged as the one who asked for the run, because the approval "
    "request has no readable record of who asked; ask again with a new request"
)


def act_binding(act: str | None) -> AbstractContextManager[Any]:
    """Bind *act* (the hosted agent of a run) for the checks of a step; nothing for ``None``."""
    if act is None:
        return nullcontext()
    return structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: act})


#: Why a run after an approval cannot look at its target as the one who asked.
NO_ASKER_FOR_THE_TARGET = (
    "MEHO cannot look at the target as the one who asked, because the approval "
    "request has no readable record of who asked"
)


def _asker(tenant_id: Any, requester: ResumeRequester | None) -> Operator | None:
    """The one who asked for a request, rebuilt from the request's record.

    The one rebuild of who asked (:func:`_rebuilt_asker`), for a requester
    read with :func:`~meho_backplane.operations.approval_queue.requester_of`.
    ``None`` when the request has no readable record of who asked, of that
    kind of session or of that profile.
    """
    if requester is None:
        return None
    return _rebuilt_asker(
        _Requester(
            tenant_id,
            requester.sub,
            requester.act,
            requester.subject,
            requester.kind,
            requester.caller_kind,
        )
    )


def _rebuilt_asker(requester: _Requester) -> Operator | None:
    """The one rebuild of who asked, for every reader of the record.

    With the kind of session the request records (``caller_kind``: the web
    console, a token, an agent) and the MCP profile of that session.
    ``None`` when the request has no readable record of who asked, of that
    kind of session or of that profile.
    """
    from meho_backplane.caller_kinds import CALLER_KINDS

    if requester.subject is None or requester.caller_kind not in CALLER_KINDS:
        return None
    try:
        rebuilt = _requester_operator(requester, requester.subject)
    except (KeyError, TypeError, ValueError):
        return None
    return rebuilt.model_copy(update={"in_code_kind": requester.caller_kind})


def run_step_caller(operator: Operator) -> tuple[Operator, str | None] | str:
    """Who a step or a child call is judged as, with the ``act`` to bind (:func:`act_binding`).

    Outside a run after a person's approval: *operator*. In such a run, always
    the one who asked for it, rebuilt from the request's record
    (``resume_requester_var``, :func:`_asker`), whoever pressed the button,
    also when that person asked. A refusal text when the request has no
    readable record of who asked.
    """
    from meho_backplane.operations.approval_queue import resume_requester_var
    from meho_backplane.operations.composite import runs_after_approval

    if not runs_after_approval():
        return operator, None
    requester = resume_requester_var.get()
    rebuilt = _asker(operator.tenant_id, requester)
    if rebuilt is None or requester is None:
        return _NO_REQUESTER
    return rebuilt, requester.act


def request_asker(request: ApprovalRequest) -> Operator | None:
    """The one who asked for *request*, as :func:`run_step_caller` gives it in the run.

    The run of an approved request looks at its target as this login
    (:func:`hidden_from_asker`). ``None`` when *request* has no readable
    record of who asked.
    """
    from meho_backplane.operations.approval_queue import requester_of

    return _asker(request.tenant_id, requester_of(request))


def target_viewer(operator: Operator) -> Operator | None:
    """Whose view of the targets counts when a call of *operator* looks one up.

    In the run of an approved request (``resume_requester_var``): the one who
    asked for it (:func:`_asker`), whoever runs it; ``None`` when the request
    has no readable record of who asked. Everywhere else: *operator*.
    """
    from meho_backplane.operations.approval_queue import resume_requester_var

    requester = resume_requester_var.get()
    if requester is None:
        return operator
    return _asker(operator.tenant_id, requester)


async def hidden_from_asker(asker: Operator, target: Any) -> bool:
    """True when *asker* cannot see *target*: it is outside the MCP profile of that session.

    Such a target counts as not there, as in ``list_targets`` of the session.
    """
    # Imported here: the ``mcp`` package imports the dispatcher.
    from meho_backplane.mcp.profiles import profile_target_denial

    return await profile_target_denial(asker.mcp_tool_profile, target) is not None


async def seen_by_caller(operator: Operator, target: Any) -> Any:
    """*target* as a call of *operator* may see it: ``None`` for a target it cannot see.

    For an operation that finds its target from its params: the row it
    loaded, or ``None`` when the row is outside the view of the caller. The
    view has two parts. A hosted agent with a connector list sees only the
    targets of those connectors (``targets_within_limit``; the run of an
    approved request binds the list its request stored). And the row is
    hidden from the one whose MCP profile counts (:func:`target_viewer`,
    :func:`hidden_from_asker`): in the run of an approved request the one
    who asked, with the profile the request records, whoever runs it.
    ``None`` also when the request has no readable record of who asked, and
    for no *target*. So a hidden target gets the answer of a target that is
    not there.
    """
    from meho_backplane.operations._target_connector_limit import targets_within_limit

    if target is None or not await targets_within_limit([target]):
        return None
    viewer = target_viewer(operator)
    if viewer is None or await hidden_from_asker(viewer, target):
        return None
    return target


@contextmanager
def bind_approved_requester(request: ApprovalRequest) -> Iterator[None]:
    """Bind *request*'s requester while a reviewer runs it.

    Who asked comes from the row (``principal_sub`` / ``principal_act``).
    The record of who asked is read with
    :func:`~meho_backplane.operations.approval_queue.requester_of`.
    Operations that call :func:`secondary_target_refusal` read the binding,
    and so does the
    step check of an agent's approved multi-step call
    (:func:`approved_agent_requester`, #6314).
    """
    from meho_backplane.operations.approval_queue import requester_of

    saved = requester_of(request)
    requester = _Requester(
        request.tenant_id,
        saved.sub,
        saved.act,
        saved.subject,
        saved.kind,
        saved.caller_kind,
    )
    token = _approved_requester_var.set(requester)
    try:
        yield
    finally:
        _approved_requester_var.reset(token)


def approved_requester_sub() -> str | None:
    """The ``sub`` of the requester bound by :func:`bind_approved_requester`, else ``None``.

    The dispatcher reads it on the approved resume path to tell the
    requester's own re-run of a failed call from a reviewer's run.
    """
    requester = _approved_requester_var.get()
    return None if requester is None else requester.sub


def approved_agent_requester() -> tuple[Operator | None, str | None] | None:
    """The bound requester when an agent asked for the call, else ``None``.

    An agent asked when the row's kind is ``agent`` (an agent login) or the
    row has an ``act`` (a hosted agent run that a person or a login
    started). Returns ``(principal, act)``: *principal* is the requester
    rebuilt from the card's record, or ``None`` when the card has no
    readable record. *act* is the row's ``act``, the hosted agent.
    """
    requester = _approved_requester_var.get()
    if requester is None:
        return None
    if requester.kind != PrincipalKind.AGENT.value and requester.act is None:
        return None
    return approved_requester()


def approved_requester() -> tuple[Operator | None, str | None] | None:
    """The bound requester of any kind (a person, a service login, an agent), else ``None``.

    Returns ``(principal, act)`` as :func:`approved_agent_requester` does:
    *principal* is ``None`` when the card has no readable record.
    """
    requester = _approved_requester_var.get()
    if requester is None:
        return None
    return _rebuilt_asker(requester), requester.act


def approved_requester_subject() -> dict[str, Any] | None:
    """The card's record of the bound requester, else ``None``.

    ``None`` also when the card has no record, or its ``sub`` does not
    match the row. ``act`` comes from the row, not from the card.
    """
    requester = _approved_requester_var.get()
    if requester is None or requester.subject is None:
        return None
    return {**requester.subject, "act": requester.act}


def _recorded_profile(subject: Mapping[str, Any]) -> str | None:
    """The MCP profile of the session that asked, as *subject* records it.

    A record with no :data:`MCP_PROFILE_KEY` was made before the profile was
    recorded: a :class:`KeyError`, so the record is not readable. A value
    that cannot be the name of a profile, for example an empty text, is a
    :class:`ValueError`: MEHO cannot use such a record either. A name that
    can be a profile comes back also when the install has no profile of
    that name any more; such a session sees no target.
    """
    profile = subject[MCP_PROFILE_KEY]
    if profile is None:
        return None
    if not is_profile_name(profile):
        raise ValueError(f"{MCP_PROFILE_KEY} is not a profile name")
    return str(profile)


def _requester_operator(requester: _Requester, subject: Mapping[str, Any]) -> Operator:
    """Rebuild the requester as an :class:`Operator` for the policy gate.

    With the MCP profile of the session that asked, so the gate and every
    target lookup see what that session saw. Only a person comes back as a
    Platform Admin, and only when the record says so; a record with no such
    key is not a Platform Admin.
    """
    kind = PrincipalKind(subject["principal_kind"])
    return Operator(
        sub=requester.sub,
        raw_jwt="",
        tenant_id=requester.tenant_id,
        tenant_role=TenantRole(subject["tenant_role"]),
        platform_admin=kind is PrincipalKind.USER and subject.get("platform_admin") is True,
        principal_kind=kind,
        client_id=subject.get("client_id"),
        mcp_tool_profile=_recorded_profile(subject),
        # The requester comes back for the policy gate, never as a web session.
        in_code_kind=token_login_kind(kind),
    )


async def _approved_requester_refusal(
    operator: Operator, write: SecondaryTargetWrite, target: Any
) -> str | None:
    """Check the bound requester of the approved request; ``None`` = allowed or none bound.

    Always from the saved record, also when the one who asked runs the
    request: the same person in the web console has another view than
    their MCP session had.
    """
    requester = _approved_requester_var.get()
    if requester is None:
        return None  # not the run of an approved request
    cannot_check = (
        f"policy_denied: the requester's policy for the write on {write.target_label} "
        f"{target.name!r} cannot be checked"
    )
    if requester.subject is None:
        return (
            f"{cannot_check} (the approval card has no requester record for "
            f"{requester.sub!r}) -- ask again so a new request records it"
        )
    principal = _rebuilt_asker(requester)
    if principal is None:
        return f"{cannot_check} (the approval card's requester record is unreadable)"
    with structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: requester.act}):
        reason = await _refusal(
            principal, write, target, approved=True, decide_only=True, for_others=True
        )
    if reason is None:
        return None
    _log.info(
        "secondary_target_requester_denied",
        requester_sub=principal.sub,
        operator_sub=operator.sub,
        target_name=target.name,
    )
    return f"policy_denied: requester {principal.sub!r}: {reason.removeprefix('policy_denied: ')}"


async def secondary_target_refusal(
    operator: Operator, write: SecondaryTargetWrite, target: Any
) -> str | None:
    """Check MEHO policy for *write* on *target*, before any appliance call; ``None`` = allowed.

    Checks the caller first:

    * ``deny`` → refused (fail closed).
    * ``auto-execute`` → allowed.
    * ``needs-approval`` → allowed only on the approved re-dispatch of this
      operation (the dispatcher binds ``policy_decision_var`` to
      ``needs-approval`` there). A dispatch that ran at once -- e.g. a
      service principal whose standing grant covers the operation but not
      the write on that target -- is refused.

    Then, in the run of an approved request
    (:func:`bind_approved_requester`), checks the requester the same way,
    live, whoever runs it: a requester ``deny`` refuses.

    Returns the refusal reason (naming the target), or ``None``.
    """
    from meho_backplane.db.models import PermissionVerdict
    from meho_backplane.operations._audit import policy_decision_var

    approved = policy_decision_var.get() == PermissionVerdict.NEEDS_APPROVAL.value
    refusal = await _refusal(operator, write, target, approved=approved)
    if refusal is not None:
        return refusal
    return await _approved_requester_refusal(operator, write, target)
