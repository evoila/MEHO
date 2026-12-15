# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""End the grants of the old policy model, at the switch to the model of release 0.50.

Revision ID: 0206
Revises: 0205
Create Date: 2026-12-07

This migration only changes data. It changes no table.

* Every live row of ``service_principal_grant``, ``sandbox_delete_grant``
  and ``run_approval`` ends now. MEHO writes ``revoked_at``, the user
  ``system:policy-0.50`` and a reason that says to make the grant again.
  A row that already ended keeps its old values.
* In ``operation_policy_override``, "approval on" becomes the risk level
  ``destructive``, and the approval flag is cleared. "Approval off" only
  clears the flag; the risk level stays.
* Agent grants (``agent_permission``) stay as they are.

One log line gives the counts. It is safe to run twice: the second run
finds nothing to change. ``downgrade()`` changes nothing: an ended grant
stays ended.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0206"
down_revision: str | None = "0205"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Alembic reads these names itself. List them in __all__, so the code-quality
# check does not report them as unused globals. Keep a plain list of strings
# with no type annotation: the check reads only that form.
__all__ = [
    "branch_labels",
    "depends_on",
    "down_revision",
    "downgrade",
    "revision",
    "upgrade",
]

# Alembic's own logger: alembic.ini shows its INFO lines.
_LOG: Final = logging.getLogger("alembic.runtime.migration")

_REVOKED_BY: Final = "system:policy-0.50"
_REVOKED_REASON: Final = "policy model of release 0.50: make it again"
_END_STANDING_GRANTS: Final[sa.TextClause] = sa.text(
    "UPDATE service_principal_grant SET revoked_at = CURRENT_TIMESTAMP, "
    "revoked_by_sub = :by, revoked_reason = :reason WHERE revoked_at IS NULL"
)

_END_SANDBOX_DELETE_GRANTS: Final[sa.TextClause] = sa.text(
    "UPDATE sandbox_delete_grant SET revoked_at = CURRENT_TIMESTAMP, "
    "revoked_by_sub = :by, revoked_reason = :reason WHERE revoked_at IS NULL"
)

_END_RUN_APPROVALS: Final[sa.TextClause] = sa.text(
    "UPDATE run_approval SET revoked_at = CURRENT_TIMESTAMP, "
    "revoked_by_sub = :by, revoked_reason = :reason WHERE revoked_at IS NULL"
)

_APPROVAL_ON_TO_DESTRUCTIVE: Final[sa.TextClause] = sa.text(
    "UPDATE operation_policy_override "
    "SET safety_level = 'destructive', requires_approval = NULL "
    "WHERE requires_approval = :on"
).bindparams(sa.bindparam("on", True))

_CLEAR_APPROVAL_OFF: Final[sa.TextClause] = sa.text(
    "UPDATE operation_policy_override SET requires_approval = NULL WHERE requires_approval = :off"
).bindparams(sa.bindparam("off", False))


def _end_live_rows(bind: sa.Connection, statement: sa.TextClause) -> int:
    """End every live row of one grant table and return how many ended."""
    result = bind.execute(statement, {"by": _REVOKED_BY, "reason": _REVOKED_REASON})
    return result.rowcount


def upgrade() -> None:
    """End the live grants and move the approval flags to the risk level."""
    bind = op.get_bind()
    grants = _end_live_rows(bind, _END_STANDING_GRANTS)
    delete_grants = _end_live_rows(bind, _END_SANDBOX_DELETE_GRANTS)
    run_approvals = _end_live_rows(bind, _END_RUN_APPROVALS)
    to_destructive = bind.execute(_APPROVAL_ON_TO_DESTRUCTIVE).rowcount
    cleared = bind.execute(_CLEAR_APPROVAL_OFF).rowcount
    _LOG.info(
        "0206 policy model of release 0.50: ended %d service principal grants, "
        "%d sandbox delete grants, %d run approvals; %d overrides with approval on "
        "now destructive, %d overrides with approval off cleared",
        grants,
        delete_grants,
        run_approvals,
        to_destructive,
        cleared,
    )


def downgrade() -> None:
    """Nothing to undo: an ended grant stays ended."""
