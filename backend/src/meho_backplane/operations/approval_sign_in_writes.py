# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Writes that can change the sign-in MEHO asks for before an approval.

An approve on the command line or REST needs a person's token of the
approval client, and a person who approves their own change of rights
needs a fresh sign-in (:mod:`meho_backplane.auth.approval_sign_in`). Some
writes of MEHO's own login realm can change how that sign-in works: the
clients MEHO uses for it, or the token claims MEHO reads from it. A
connector registers a check for such an op with
:func:`register_approval_sign_in_check`.

In MEHO's own login realm, a request for which the check passes
(:func:`approval_sign_in_check`) always waits, also for a platform admin in
the web console
(:func:`~meho_backplane.operations.grant_approval.may_make_alone`). A
platform admin approves it like every other change of rights in that realm;
that may be the platform admin who asked
(:func:`~meho_backplane.operations.grant_approval.check_grant_approval`).

The check reads the params and the approval card only (no I/O). When the
card does not hold what the check needs, the check passes.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from meho_backplane.db.models import ApprovalRequest

__all__ = [
    "approval_sign_in_check",
    "register_approval_sign_in_check",
]

#: op_id -> a check of a request: True when it can change the approval sign-in.
_CHECKS: dict[str, Callable[[ApprovalRequest], bool]] = {}


def register_approval_sign_in_check(op_id: str, check: Callable[[ApprovalRequest], bool]) -> None:
    """Record that a request of *op_id* can change the approval sign-in when *check* passes.

    *check* reads the request's params and its ``proposed_effect`` only.
    """
    _CHECKS[op_id] = check


def approval_sign_in_check(request: ApprovalRequest) -> bool:
    """True when the check registered for the op of *request* passes on it.

    ``False`` for an op with no check. The caller decides whether the
    request is in MEHO's own login realm.
    """
    check = _CHECKS.get(request.op_id)
    return check is not None and check(request)
