# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``tenant_admin``-and-a-person gate of authoring writes on REST.

Sensor, dashboard and runbook template writes, a dashboard import and a
runbook run reassign are for people on REST. The role check runs first, so a
login with a lower role (also an agent, whose role MEHO caps at
``operator``) gets ``insufficient_role``. A machine login (agent, service or
runner) that holds ``tenant_admin`` then gets 403
``human_principal_required`` with a text that names its own path: the MCP
admin tools, which need the ``mcp:admin`` scope.
"""

from __future__ import annotations

from typing import Any, Final

from fastapi import Depends

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import ensure_human_principal, require_role

__all__ = [
    "MACHINE_DASHBOARD_WRITE_REMEDIATION",
    "MACHINE_RUNBOOK_WRITE_REMEDIATION",
    "MACHINE_SENSOR_WRITE_REMEDIATION",
    "require_admin_person",
]

MACHINE_SENSOR_WRITE_REMEDIATION: Final[str] = (
    "sensor writes on REST are for people. A machine login (agent, service or "
    "runner) creates or deletes a sensor with the MCP tools meho_sensor_create "
    "and meho_sensor_delete (they need the mcp:admin scope). A person changes "
    "a sensor in the operator console or with the meho CLI."
)

MACHINE_DASHBOARD_WRITE_REMEDIATION: Final[str] = (
    "dashboard writes and imports on REST are for people. A person creates, "
    "changes, deletes or imports a dashboard in the operator console or with "
    "the meho CLI."
)

MACHINE_RUNBOOK_WRITE_REMEDIATION: Final[str] = (
    "runbook template writes and run reassigns on REST are for people. A "
    "machine login (agent, service or runner) uses the MCP tools "
    "meho_runbook_draft_template, meho_runbook_edit_template, "
    "meho_runbook_publish_template, meho_runbook_deprecate_template, "
    "meho_runbook_discard_template and meho_runbook_reassign (they need the "
    "mcp:admin scope). A person uses the operator console or the meho CLI."
)

_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))


def require_admin_person(remediation: str) -> Any:
    """Return a ``Depends`` that needs ``tenant_admin`` and then a person.

    *remediation* is the text after the ``human_principal_required:``
    prefix of the 403 a machine login gets.
    """

    def _require_admin_person(operator: Operator = _require_admin) -> Operator:
        ensure_human_principal(operator, remediation=remediation)
        return operator

    return Depends(_require_admin_person)
