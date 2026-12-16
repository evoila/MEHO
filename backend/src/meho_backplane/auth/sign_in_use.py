# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""What a sign-in has already been used for.

The removal of a person's own block needs a fresh sign-in that approved
nothing (:mod:`meho_backplane.auth.principal_block`). Three kinds of audit
row name a sign-in:

* an approve of a waiting request (``approval.decision`` audit row, the
  sign-in is in ``payload["approval_auth"]``);
  a reject row is no use, also when it holds ``approval_auth``;
* an approve of the operation list of a run (the audit row of the
  ``run_approval.approve`` request with a ``2xx`` answer, the sign-in is in
  ``payload["approval_auth"]``); the row of a refused approve is no use;
* the removal of the person's own block (``principal.unblock`` audit row,
  the sign-in is in ``payload["sign_in"]``).

All three keep the same ``sign_in_key``: a hash of ``sub``, ``sid`` and
``auth_time``
(:meth:`~meho_backplane.auth.approval_sign_in.ApprovalAuth.sign_in_key`).
:func:`earlier_sign_in_uses` reads the person's earlier rows of all three
kinds. An approve asks nothing about its sign-in, so it does not read them.

The unblock takes the advisory lock of the sign-in first
(:func:`~meho_backplane.operations.approval_queue.take_approval_lock`, scope
``approval-sign-in``), and so does each of the two approves. Each approve
commits its audit row together with the approve. So an own unblock and an
approve with one sign-in at the same moment run one after the other.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.fresh_sign_in import CLOCK_SKEW_SECONDS
from meho_backplane.db.models import AuditLog

__all__ = ["SIGN_IN_LOCK_SCOPE", "SignInUse", "earlier_sign_in_uses"]

#: The scope of the advisory lock that orders two uses of one sign-in.
SIGN_IN_LOCK_SCOPE: Final[str] = "approval-sign-in"

_APPROVAL_PATH: Final[str] = "approval.decision"
_UNBLOCK_OP_ID: Final[str] = "principal.unblock"
_UNBLOCK_PATH_PREFIX: Final[str] = "/api/v1/principals/blocked/"
_RUN_APPROVAL_OP_ID: Final[str] = "run_approval.approve"
_RUN_APPROVAL_PATH_PREFIX: Final[str] = "/api/v1/service-principals/run-approvals/"
_UI_RUN_APPROVAL_PATH_PREFIX: Final[str] = "/ui/run-approvals/"


@dataclass(frozen=True)
class SignInUse:
    """One earlier use of a sign-in.

    *kind* is ``approval`` or ``unblock``.
    """

    kind: Literal["approval", "unblock"]


def _use_of(path: str, status_code: int, payload: Any, sign_in_key: str) -> SignInUse | None:
    """The use a row records for *sign_in_key*, or ``None``."""
    if not isinstance(payload, dict):
        return None
    if path == _APPROVAL_PATH:
        approved = payload.get("decision") != "rejected"
    elif path.startswith((_RUN_APPROVAL_PATH_PREFIX, _UI_RUN_APPROVAL_PATH_PREFIX)):
        # The row of the request: only a committed approve that MEHO answered with 2xx.
        approved = (
            payload.get("op_id") == _RUN_APPROVAL_OP_ID
            and 200 <= status_code < 300
            and payload.get("outcome") != "refused"
        )
    else:
        return _unblock_use(payload, sign_in_key)
    return _approval_use(payload, sign_in_key) if approved else None


def _unblock_use(payload: dict[str, Any], sign_in_key: str) -> SignInUse | None:
    """The own unblock that *payload* records for *sign_in_key*, or ``None``."""
    earlier = payload.get("sign_in")
    if (
        payload.get("op_id") == _UNBLOCK_OP_ID
        and isinstance(earlier, dict)
        and earlier.get("sign_in_key") == sign_in_key
    ):
        return SignInUse("unblock")
    return None


def _approval_use(payload: dict[str, Any], sign_in_key: str) -> SignInUse | None:
    """The approve that *payload* records for *sign_in_key*, or ``None``."""
    earlier = payload.get("approval_auth")
    if isinstance(earlier, dict) and earlier.get("sign_in_key") == sign_in_key:
        return SignInUse("approval")
    return None


async def earlier_sign_in_uses(
    session: AsyncSession, *, sub: str, sign_in_key: str, auth_time: int
) -> list[SignInUse]:
    """Return the earlier uses of the sign-in *sign_in_key* of person *sub*.

    The scan reads the person's audit rows written since the sign-in. It
    starts :data:`~meho_backplane.auth.fresh_sign_in.CLOCK_SKEW_SECONDS`
    before ``auth_time``: the fresh sign-in check accepts an ``auth_time``
    that far in the future, so an earlier use can have an audit time before
    ``auth_time``. The scan is short: the sign-in of an own unblock is
    minutes old.
    """
    since = datetime.fromtimestamp(auth_time - CLOCK_SKEW_SECONDS - 1, UTC)
    rows = await session.execute(
        select(AuditLog.path, AuditLog.status_code, AuditLog.payload).where(
            AuditLog.operator_sub == sub,
            AuditLog.occurred_at >= since,
            or_(
                AuditLog.path == _APPROVAL_PATH,
                AuditLog.path.startswith(_RUN_APPROVAL_PATH_PREFIX),
                AuditLog.path.startswith(_UI_RUN_APPROVAL_PATH_PREFIX),
                AuditLog.path.startswith(_UNBLOCK_PATH_PREFIX),
            ),
        )
    )
    uses = (_use_of(path, code, payload, sign_in_key) for path, code, payload in rows)
    return [use for use in uses if use is not None]
