# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""End every live standing grant that names its targets by a selector.

Revision ID: 0213
Revises: 0212
Create Date: 2026-12-18

This migration only changes data. It changes no table.

A standing grant now names an explicit list of targets, each by its id.
The target selector (a product in ``target_product`` and/or a name pattern
in ``target_name_pattern``) is gone, and MEHO matches no call with it.
Every live row of ``service_principal_grant`` with a selector ends now:
MEHO writes ``revoked_at``, the user ``system:target-list`` and a reason
that names the old selector and says to make a grant that names each
target. An operator finds these grants in the grant list with ended grants
shown (``meho service-principals grants list --include-revoked``).

A row that already ended keeps its old values. A grant with one target or
with no target stays as it is. One log line gives the count. It is safe to
run twice: the second run finds nothing to change. ``downgrade()`` changes
nothing: an ended grant stays ended.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0213"
down_revision: str | None = "0212"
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

_REVOKED_BY: Final = "system:target-list"
_END_SELECTOR_GRANTS: Final[sa.TextClause] = sa.text(
    "UPDATE service_principal_grant SET revoked_at = CURRENT_TIMESTAMP, "
    "revoked_by_sub = :by, revoked_reason = "
    "'target selector removed (product ' || COALESCE(target_product, '-') || "
    "', name pattern ' || COALESCE(target_name_pattern, '-') || "
    "'): make a grant that names each target' "
    "WHERE revoked_at IS NULL "
    "AND (target_product IS NOT NULL OR target_name_pattern IS NOT NULL)"
)


def upgrade() -> None:
    """End the live standing grants that name their targets by a selector."""
    ended = op.get_bind().execute(_END_SELECTOR_GRANTS, {"by": _REVOKED_BY}).rowcount
    _LOG.info("0213 standing grants name a list of targets: ended %d selector grants", ended)


def downgrade() -> None:
    """Nothing to undo: an ended grant stays ended."""
