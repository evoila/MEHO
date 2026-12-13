# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Add the approver's role and relation to ``run_approval``.

Revision ID: 0209
Revises: 0208
Create Date: 2026-12-13

Two columns, both nullable text: ``approver_role`` and
``approver_relation``. The approve of a run approval stores the role and the
relation that the one approve rule read for the person who approved it.
When a call asks for the cover of the run approval, MEHO asks the rule
with them, for the call's level in force. The rule reads the policy files
that the call is decided with.

A run approval approved before this migration gets NULL in both. It covers
no call: a call it named waits for a person, and the add-on asks for a new
run approval. ``downgrade()`` drops both columns.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0209"
down_revision: str | None = "0208"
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

_TABLE = "run_approval"


def upgrade() -> None:
    """Add both columns; every existing row gets NULL."""
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.add_column(sa.Column("approver_role", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("approver_relation", sa.Text(), nullable=True))


def downgrade() -> None:
    """Drop both columns."""
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.drop_column("approver_relation")
        batch_op.drop_column("approver_role")
