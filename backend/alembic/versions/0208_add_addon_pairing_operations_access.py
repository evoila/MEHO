# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Add the operations choice to ``addon_pairing``.

Revision ID: 0208
Revises: 0207
Create Date: 2026-12-10

One column, ``operations_access``, not null, default false. The person who
pairs an add-on chooses whether it may use operations. MEHO reads the column
to pick the short list of routes the add-on reaches.

Existing pairings get false: they keep no access to operations, as their
login has the Reader role. ``downgrade()`` drops the column.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0208"
down_revision: str | None = "0207"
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

_TABLE = "addon_pairing"


def upgrade() -> None:
    """Add the column; every existing pairing gets false."""
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.add_column(
            sa.Column(
                "operations_access",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.drop_column("operations_access")
