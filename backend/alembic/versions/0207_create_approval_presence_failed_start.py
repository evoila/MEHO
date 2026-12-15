# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Create ``approval_presence_failed_start``.

Revision ID: 0207
Revises: 0206
Create Date: 2026-12-08

One row per passkey touch of a console approve that could not start. The
row names the approval request, a keyed hash of the console session, the
touch challenge and the reason. With it, the audit row of an approve
without a passkey still says that a touch was tried, also after a restart
of MEHO. Nothing writes the table while the ``APPROVAL_PRESENCE_TOUCH``
switch is off.

The table is new and empty, so the migration changes no row of another
table. ``downgrade()`` drops the index and the table, with the rows in it.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0207"
down_revision: str | None = "0206"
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

_TABLE = "approval_presence_failed_start"
_INDEX = "approval_presence_failed_start_request_idx"


def upgrade() -> None:
    """Create the table and the index of its one lookup."""
    op.create_table(
        _TABLE,
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("session_mark", sa.Text(), nullable=False),
        sa.Column("challenge_id", sa.Uuid(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "reason IN ('not_started_keycloak_unavailable', 'not_started_not_configured')",
            name="ck_approval_presence_failed_start_reason",
        ),
    )
    op.create_index(_INDEX, _TABLE, ["request_id", "session_mark"])


def downgrade() -> None:
    """Drop the index, then the table."""
    op.drop_index(_INDEX, table_name=_TABLE)
    op.drop_table(_TABLE)
