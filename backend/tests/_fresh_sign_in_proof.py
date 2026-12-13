# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The proof of a sign-in from just now, for tests that approve at the service level.

A person who approves their own change of rights needs a sign-in at most
``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old
(:func:`~meho_backplane.operations.approval_queue.fresh_sign_in_missing`).
The routes bring the proof of the sign-in. A test that calls
:func:`~meho_backplane.operations.approval_queue.approve_request` itself
brings this one, so the test is about the approve rule and not about the
age of a sign-in.
"""

from __future__ import annotations

import time
from typing import Literal

from meho_backplane.auth.approval_sign_in import ApprovalAuth

__all__ = ["fresh_proof"]


def fresh_proof(channel: Literal["rest", "web"] = "web") -> ApprovalAuth:
    """The proof of an approve whose sign-in is from just now."""
    method: Literal["session", "approval_sign_in"] = (
        "session" if channel == "web" else "approval_sign_in"
    )
    return ApprovalAuth(channel=channel, method=method, auth_time=int(time.time()))
