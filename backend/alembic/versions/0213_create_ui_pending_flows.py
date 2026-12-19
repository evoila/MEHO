# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Create ``ui_pending_flows``.

Revision ID: 0213
Revises: 0212
Create Date: 2026-12-18

The console kept each unfinished sign-in and passkey touch (the PKCE
``code_verifier``, the browser binding, the return path and the touch
data) in the memory of one backplane process. With two or more replicas
and no sticky Ingress cookie, Keycloak sent the browser back to another
replica, which did not know the flow, and the sign-in started over.

The flows now live in this table, so every replica sees them. A row has
the SHA-256 of the OAuth ``state`` (never the ``state`` itself), the
Fernet-encrypted flow, and when it started. A flow is taken once (the
row is deleted when the callback reads it) and ends after 10 minutes.

The table is new and empty. Flows in process memory at upgrade time are
lost: a person in the middle of a sign-in signs in again. ``downgrade()``
drops the index and the table.
"""

from collections.abc import Sequence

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

_TABLE = "ui_pending_flows"


def upgrade() -> None:
    """Create the table and its index."""
    op.create_table(
        _TABLE,
        sa.Column("state_hash", sa.Text(), primary_key=True, nullable=False),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ui_pending_flows_created_at_idx", _TABLE, ["created_at"])


def downgrade() -> None:
    """Drop the index, then the table."""
    op.drop_index("ui_pending_flows_created_at_idx", table_name=_TABLE)
    op.drop_table(_TABLE)
