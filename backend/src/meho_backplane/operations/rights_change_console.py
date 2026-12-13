# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The checks of a change of rights that the web console asks for.

A change of rights is an operation registered with
:func:`~meho_backplane.operations.grant_approval.register_rights_change_op`
or :func:`~meho_backplane.operations.grant_approval.register_grant_op`
(the Keycloak writes that change who has rights, ``policy.apply`` and
``policy.classify``). Since the policy model of release 0.50 such a call
gets the answer of every other call of its level, also when an Admin makes
it with a click in the web console: it waits when its level in force or a
rule of the policy file says so, and a person with the right role approves
it.

What this module still holds:

* :func:`params_write_credential`, with the check that a connector
  registers with :func:`register_credential_params_check`: whether the
  params of a call carry a credential, such as a client secret or a
  password.
* :func:`register_no_login_realm_op`: an operation that is a change of
  rights but never writes a login realm.
* :func:`console_check`: whether the console session has a fresh
  sign-in, whether the approval card builds against the
  live system and names who the change gives rights to, and whether the
  admin may make the change alone
  (:func:`~meho_backplane.operations.grant_approval.may_make_alone`). Only
  the shadow run of the old evaluator asks it
  (:mod:`meho_backplane.policy.shadow`); it decides no call.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.operations.grant_approval import (
    grant_facts,
    may_make_alone,
)

if TYPE_CHECKING:
    from meho_backplane.auth.approval_sign_in import ApprovalAuth
    from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor

__all__ = [
    "ConsoleCheck",
    "console_check",
    "params_write_credential",
    "register_credential_params_check",
    "register_no_login_realm_op",
]

_log = structlog.get_logger(__name__)

#: op_id -> a check of the call's params: True when they carry a credential.
#: The check reads the params only (no I/O).
_CREDENTIAL_PARAMS_CHECKS: dict[str, Callable[[dict[str, Any]], bool]] = {}


def register_credential_params_check(op_id: str, check: Callable[[dict[str, Any]], bool]) -> None:
    """Record that a call of *op_id* writes a credential when *check* passes on its params.

    Such a call always waits for a person.
    """
    _CREDENTIAL_PARAMS_CHECKS[op_id] = check


def params_write_credential(op_id: str, params: dict[str, Any] | None) -> bool:
    """True when the params of a call of *op_id* carry a credential. Reads no I/O."""
    check = _CREDENTIAL_PARAMS_CHECKS.get(op_id)
    return check is not None and isinstance(params, dict) and check(params)


@dataclass(frozen=True)
class ConsoleCheck:
    """The answer of :func:`console_check`: run at once, wait, or refuse.

    ``refusal`` is the text of a refused call. ``waits`` is ``True`` when
    the call waits for approval, as every other change of rights does. A
    call with neither runs at once; ``sign_in`` is then its sign-in proof.
    """

    waits: bool = False
    refusal: str | None = None
    sign_in: ApprovalAuth | None = None


#: Operations that are a change of rights but never write a login realm,
#: so a console call of them needs no card facts of who it gives rights to.
_NO_LOGIN_REALM_OPS: set[str] = set()


def register_no_login_realm_op(op_id: str) -> None:
    """Record that *op_id* never writes a login realm (:func:`console_check`)."""
    _NO_LOGIN_REALM_OPS.add(op_id)


async def _console_sign_in(operator: Operator) -> ApprovalAuth | None:
    # Imported late: the console's sign-in store is part of the web interface.
    from meho_backplane.ui.routes.approvals.sign_in import console_run_auth

    return await console_run_auth(operator)


def _card_built(card: dict[str, Any] | None) -> bool:
    return (
        isinstance(card, dict)
        and isinstance(card.get("preview"), dict)
        and not card.get("preview_unavailable")
    )


def _card_names_who(request: ApprovalRequest) -> bool:
    """True when the card says who the change gives rights to.

    A change of one login or group names that login or group. In MEHO's own
    login realm every other change of rights needs only the card's facts
    of the realm, since only a platform admin makes it alone there.
    """
    if request.op_id in _NO_LOGIN_REALM_OPS:
        return True
    facts = grant_facts(request)
    preview = (request.proposed_effect or {}).get("preview")
    if facts is None or not (isinstance(preview, dict) and isinstance(preview.get("grant"), dict)):
        return False
    if not (facts.for_login or facts.for_group):
        return facts.login_realm
    return not (facts.for_login and facts.user_id is None) and not (
        facts.for_group and facts.group_id is None
    )


async def console_check(
    operator: Operator,
    *,
    connector_id: str | None,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any] | None,
) -> ConsoleCheck:
    """Whether *operator*'s change of rights in the console runs at once, waits, or is refused.

    In this order:

    * the op's own check before a wait for approval
      (:func:`~meho_backplane.operations._park_check.park_check_refusal`)
      refuses the call, as it would refuse a call that waits;
    * the call waits when the console session has no fresh sign-in (a
      sign-in at most ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old);
    * the call waits when its approval card does not build against the
      live system. Outside MEHO's own login realm it also waits when the
      card does not name the one login or group the change gives rights
      to. Only an operation registered with :func:`register_no_login_realm_op`
      needs no such facts;
    * the call waits when the admin may not make the change alone
      (:func:`~meho_backplane.operations.grant_approval.may_make_alone`):
      in MEHO's own login realm only a platform admin does. The approve
      then needs a platform admin.
    """
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations._park_check import park_check_refusal
    from meho_backplane.operations.approval_object_check import live_card

    op_id = descriptor.op_id
    call_params = params or {}
    refused = await park_check_refusal(
        op_id=op_id,
        connector_id=connector_id or "",
        descriptor=descriptor,
        operator=operator,
        target=target,
        params=call_params,
        duration_ms=0.0,
    )
    if refused is not None:
        reason = (refused.extras or {}).get("reason")
        text = reason if isinstance(reason, str) else (refused.error or "refused")
        return ConsoleCheck(refusal=text)
    sign_in = await _console_sign_in(operator)
    if sign_in is None:
        _log.info("rights_change_console_waits_for_sign_in", op_id=op_id, operator_sub=operator.sub)
        return ConsoleCheck(waits=True)
    card = None
    if connector_id is not None:
        card = await live_card(
            operator, connector_id=connector_id, op_id=op_id, target=target, params=call_params
        )
    request = ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=operator.tenant_id,
        principal_sub=operator.sub,
        op_id=op_id,
        connector_id=connector_id or "",
        params=call_params,
        proposed_effect=card or {},
        rights_change=True,
    )
    if not _card_built(card) or not _card_names_who(request):
        _log.info("rights_change_console_waits_for_card", op_id=op_id, operator_sub=operator.sub)
        return ConsoleCheck(waits=True)
    if not may_make_alone(operator, request):
        _log.info("rights_change_console_waits_for_role", op_id=op_id, operator_sub=operator.sub)
        return ConsoleCheck(waits=True)
    return ConsoleCheck(sign_in=sign_in)
