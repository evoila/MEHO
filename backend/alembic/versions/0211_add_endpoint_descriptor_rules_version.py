# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Add the catalog rules version to ``endpoint_descriptor``.

Revision ID: 0211
Revises: 0210
Create Date: 2026-12-15

One nullable column, ``rules_version``. Each import of an API file writes
it for every operation: the catalog version whose safety rules the import
used, for example ``9.0`` for an import under the label ``9.0.2`` (#8129).

Existing rows start as ``NULL``. For them MEHO works the version out from
the label, until the connector's API file is imported again. An older build
never reads the column, so a rollback is safe.

``downgrade()`` drops the column.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0211"
down_revision: str | None = "0210"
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

_TABLE = "endpoint_descriptor"


def upgrade() -> None:
    """Add the nullable column."""
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.add_column(sa.Column("rules_version", sa.Text(), nullable=True))


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.drop_column("rules_version")
