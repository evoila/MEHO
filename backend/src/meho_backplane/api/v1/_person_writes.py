# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The person-and-``tenant_admin`` gate of authoring writes on REST.

Sensor writes and a sensor run now, dashboard writes and a dashboard import,
runbook template writes, a runbook run reassign and a runner's check
assignment are for people. The person check runs first: a machine login
(agent, service or runner) gets 403 ``human_principal_required`` whatever
its role, before the role check and before MEHO reads the body. A person
below ``tenant_admin`` then gets ``insufficient_role``. The MCP tools of
the same writes are for people too (:mod:`meho_backplane.mcp.human_only`).
"""

from __future__ import annotations

from typing import Any, Final

from fastapi import Depends, Request

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import ensure_human_principal, require_role
from meho_backplane.middleware import verify_jwt_and_bind

__all__ = [
    "MACHINE_ASSIGNMENT_WRITE_REMEDIATION",
    "MACHINE_DASHBOARD_WRITE_REMEDIATION",
    "MACHINE_RUNBOOK_WRITE_REMEDIATION",
    "MACHINE_SENSOR_WRITE_REMEDIATION",
    "require_admin_person",
]

MACHINE_SENSOR_WRITE_REMEDIATION: Final[str] = (
    "sensor writes and a sensor run now are for people. A machine login "
    "(agent, service or runner) cannot create, change, delete, pause, resume "
    "or run a sensor. A person does it in the operator console or with the "
    "meho CLI."
)

MACHINE_DASHBOARD_WRITE_REMEDIATION: Final[str] = (
    "dashboard writes and imports are for people. A person creates, "
    "changes, deletes or imports a dashboard in the operator console or with "
    "the meho CLI."
)

MACHINE_RUNBOOK_WRITE_REMEDIATION: Final[str] = (
    "runbook template writes and run reassigns are for people. A machine "
    "login (agent, service or runner) cannot draft, edit, publish, deprecate "
    "or discard a template, or reassign a run. A person does it in the "
    "operator console or with the meho CLI."
)

MACHINE_ASSIGNMENT_WRITE_REMEDIATION: Final[str] = (
    "writing a runner's check assignment is for people. A runner only reads "
    "its assignment. A person writes it with this same call, signed in with "
    "their own login."
)

_admin_role_check = require_role(TenantRole.TENANT_ADMIN)
_verified_operator = Depends(verify_jwt_and_bind)


def require_admin_person(remediation: str) -> Any:
    """Return a ``Depends`` that needs a person and then ``tenant_admin``.

    *remediation* is the text after the ``human_principal_required:``
    prefix of the 403 a machine login gets.
    """

    def _require_admin_person(
        request: Request,
        operator: Operator = _verified_operator,
    ) -> Operator:
        ensure_human_principal(operator, remediation=remediation)
        return _admin_role_check(operator, request)

    return Depends(_require_admin_person)
