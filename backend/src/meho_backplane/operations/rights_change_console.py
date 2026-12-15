# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Whether the params of a change of rights carry a credential.

A change of rights is an operation registered with
:func:`~meho_backplane.operations.grant_approval.register_rights_change_op`
or :func:`~meho_backplane.operations.grant_approval.register_grant_op`
(the Keycloak writes that change who has rights, ``policy.apply`` and
``policy.classify``). Since the policy model of release 0.50 such a call
gets the answer of every other call of its level, also when an Admin makes
it with a click in the web console: it waits when its level in force or a
rule of the policy file says so, and a person with the right role approves
it.

What this module holds:

* :func:`params_write_credential`, with the check that a connector
  registers with :func:`register_credential_params_check`: whether the
  params of a call carry a credential, such as a client secret or a
  password.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

__all__ = ["params_write_credential", "register_credential_params_check"]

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
