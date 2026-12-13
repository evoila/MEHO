# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The sign-in of a console approve, and the console's fresh sign-in.

A console approve takes the session's own sign-in
(:func:`web_approval_auth`): a signed-in person with the right role
approves with one click, also a ``destructive`` request. The console asks
for no new sign-in.

Two approves ask for a fresh sign-in: a person who approves their own
change of rights, and the approve of a policy edit that turns approval off
or lowers a risk level, need a sign-in at most
``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old
(:func:`~meho_backplane.operations.approval_queue.fresh_sign_in_missing`).
The approval window then shows a link to a new console login that asks
for the credentials (:func:`fresh_sign_in_url`) in place of the Approve
button (:func:`approve_sign_in_state`).

A dangerous setting in the console needs the same fresh sign-in
(:func:`console_run_auth`), for example confirming the attributes of an
imported group.

Test mode (``YOLO_MODE``): the one robot login it names decides with the
proof of its own session, marked as the robot's, and no fresh sign-in is
asked from it for the approve of its own change of rights. The approve of
a policy edit that loosens asks it like every person. Every other login,
and every other step that needs a fresh sign-in, keeps its rule.
"""

from __future__ import annotations

from dataclasses import replace

from meho_backplane.auth.approval_sign_in import (
    ApprovalAuth,
    session_auth,
    test_mode_robot_auth,
)
from meho_backplane.auth.fresh_sign_in import has_fresh_sign_in
from meho_backplane.auth.operator import Operator
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_queue import fresh_sign_in_missing
from meho_backplane.ui.auth.routes import login_location
from meho_backplane.yolo_mode import is_test_mode_robot

__all__ = [
    "approve_sign_in_state",
    "console_run_auth",
    "fresh_sign_in_url",
    "web_approval_auth",
]


def fresh_sign_in_url(return_to: str) -> str:
    """The console login that asks for the credentials again, then comes back to *return_to*."""
    return login_location(return_to, fresh_sign_in=True)


def web_approval_auth(operator: Operator) -> ApprovalAuth:
    """The proof for a console approve by *operator*: the session's own sign-in.

    With test mode on, the robot login it names gets the proof marked as
    the robot's (:func:`~meho_backplane.auth.approval_sign_in.test_mode_robot_auth`).
    """
    if is_test_mode_robot(operator):
        return test_mode_robot_auth(operator)
    return session_auth(operator)


async def console_run_auth(operator: Operator) -> ApprovalAuth | None:
    """The proof of a fresh sign-in for a dangerous setting in the console, or ``None``.

    The session's own sign-in must be at most
    ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old
    (:func:`~meho_backplane.auth.fresh_sign_in.has_fresh_sign_in`).
    ``None`` for an older sign-in, and for a call that did not come from a
    console session. The proof records the method ``fresh_sign_in``: MEHO
    checked the age of the sign-in.
    """
    if not operator.web_session or not has_fresh_sign_in(operator):
        return None
    return replace(session_auth(operator), method="fresh_sign_in")


def approve_sign_in_state(
    operator: Operator, approval: ApprovalRequest, return_to: str
) -> tuple[bool, str]:
    """``(needs a fresh sign-in, the sign-in link)`` for the Approve button of *approval*.

    The approve of the person's own change of rights, and of a policy edit
    that turns approval off or lowers a risk level, can need one
    (:func:`~meho_backplane.operations.approval_queue.fresh_sign_in_missing`).
    """
    needs_sign_in = fresh_sign_in_missing(operator, approval, web_approval_auth(operator))
    return needs_sign_in, fresh_sign_in_url(return_to)
