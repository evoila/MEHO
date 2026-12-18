# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The rights check of a read that calls a connector outside ``call_operation``.

Two routes read a vendor system through a connector without going through
the operation dispatch: a topology refresh (``topology.refresh``) and a
target discovery (``targets.discover``). They must follow the same limits a
``safe`` operation follows, before MEHO calls the connector:

* an agent login that MEHO revoked is refused, also while its token is
  still valid. Both logins count: the caller, when it is an agent, and the
  agent of a hosted agent run that a person started;
* an **agent** needs a grant that lets it run the op on the target at once
  (``auto-execute``). No grant, a ``deny`` grant, or a ``needs-approval``
  grant refuses the read: these routes cannot wait for a person's approval.
  In a hosted agent run, the run's agent needs that grant;
* a **service login** with a read scope reads only targets inside that scope
  (:func:`~meho_backplane.operations.service_read_scopes.read_scope_denial`).
  A read with no target needs the scope's "no target" entry.

A person and the scheduler's system login pass both checks. Any other
login kind (a runner) is refused.
"""

from __future__ import annotations

from typing import Any

import structlog

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.auth.permissions import resolve_verdict
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import PermissionVerdict
from meho_backplane.operations._validate import _revoked_agent_denial
from meho_backplane.operations.decide_call import _agents
from meho_backplane.operations.deny_reasons import (
    AGENT_GRANT_DENIED,
    AGENT_NO_GRANT,
    POLICY_DENIED,
    READ_SCOPE_DENIED,
    is_agent_no_grant,
)
from meho_backplane.operations.service_read_scopes import read_scope_denial

__all__ = ["LiveReadDeniedError", "ensure_live_read_allowed"]

_log = structlog.get_logger(__name__)


class LiveReadDeniedError(Exception):
    """The caller may not run this read on this target.

    ``code`` is the stable error code (``agent_no_grant``,
    ``agent_grant_denied``, ``read_scope_denied`` or ``policy_denied``).
    ``reason`` says why and how a person changes it.
    """

    def __init__(self, code: str, reason: str) -> None:
        self.code = code
        self.reason = reason
        super().__init__(reason)


async def _agent_denial(
    operator: Operator, *, op_id: str, target: Any
) -> LiveReadDeniedError | None:
    """The refusal of an agent whose grants do not let it run *op_id* at once."""
    async with get_sessionmaker()() as session:
        verdict, reason = await resolve_verdict(
            session=session,
            operator=operator,
            op_id=op_id,
            safety_level="safe",
            target_id=None if target is None else target.id,
        )
    if verdict is PermissionVerdict.AUTO_EXECUTE:
        return None
    if is_agent_no_grant(reason):
        return LiveReadDeniedError(AGENT_NO_GRANT, reason)
    if verdict is PermissionVerdict.NEEDS_APPROVAL:
        reason = f"{reason}; this read cannot wait for approval, so it is refused"
    return LiveReadDeniedError(AGENT_GRANT_DENIED, reason)


async def _denial(operator: Operator, *, op_id: str, target: Any) -> LiveReadDeniedError | None:
    """The refusal of *operator* for *op_id* on *target*, or ``None``."""
    revoked = await _revoked_agent_denial(operator)
    if revoked is not None:
        return LiveReadDeniedError(POLICY_DENIED, revoked)
    for agent in _agents(operator, resolve_actor_sub()):
        denied = await _agent_denial(agent, op_id=op_id, target=target)
        if denied is not None:
            return denied
    kind = operator.principal_kind
    if kind is PrincipalKind.SERVICE:
        reason = await read_scope_denial(operator=operator, target=target)
        return None if reason is None else LiveReadDeniedError(READ_SCOPE_DENIED, reason)
    if kind in (PrincipalKind.USER, PrincipalKind.AGENT):
        return None
    return LiveReadDeniedError(
        POLICY_DENIED, f"{POLICY_DENIED}: a {kind.value} login may not run {op_id!r}"
    )


async def ensure_live_read_allowed(operator: Operator, *, op_id: str, target: Any) -> None:
    """Raise :class:`LiveReadDeniedError` when *operator* may not run *op_id* on *target*.

    *target* is the target row, or ``None`` for a read with no target. Reads
    the agent rows, the caller's grant rows or read scope; writes nothing.
    """
    denied = await _denial(operator, op_id=op_id, target=target)
    if denied is None:
        return
    _log.info(
        "live_read_denied",
        op_id=op_id,
        code=denied.code,
        operator_sub=operator.sub,
        actor_sub=resolve_actor_sub(),
        tenant_id=str(operator.tenant_id),
        target_id=None if target is None else str(target.id),
    )
    raise denied
