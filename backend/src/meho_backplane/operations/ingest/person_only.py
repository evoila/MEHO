# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The refusal text for connector setup writes that only a person may make.

Importing a connector, switching it on or off, editing one of its
operations or groups, deleting it, and turning a built-in operation on or off for a
tenant decide what every agent of the tenant can call. A machine login
(agent, service or runner) is refused on REST
(:func:`~meho_backplane.auth.rbac.ensure_human_principal`) and on MCP
(:func:`~meho_backplane.mcp.human_only.person_only_check`) with this text.
"""

from __future__ import annotations

from typing import Final

CONNECTOR_SETUP_PERSON_ONLY: Final[str] = (
    "only a person may import, switch on, switch off, edit or delete a connector, "
    "or turn its operations on or off for a tenant, because these decide what "
    "every agent can call. Ask a person to do it in the operator console or with "
    "the meho CLI."
)
