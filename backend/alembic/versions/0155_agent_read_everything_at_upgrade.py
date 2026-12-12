# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step that changes nothing. It keeps the chain of revisions whole.

Revision ID: 0155
Revises: 0154
Create Date: 2026-11-10

An upgrade hands out no grant and removes none. An agent login with no
matching grant is refused, so an admin makes a grant for each agent that
must keep working.

Releases 0.47 to 0.49 ran this revision as a data step: it gave every
agent one "read everything" row in ``agent_permission``, with
``created_by_sub`` = ``meho:upgrade-read-everything``. A database that
ran it then keeps those rows: they are ordinary grants, and an admin
removes them like any other grant. A database that reaches this revision
now gets no row.

``downgrade()`` changes nothing either: a grant row that exists stays.
"""

from collections.abc import Sequence

# revision identifiers, used by Alembic.
revision: str = "0155"
down_revision: str | None = "0154"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Alembic reads these names itself. List them in __all__, so the code-quality
# check does not report them as unused globals.
__all__ = [
    "branch_labels",
    "depends_on",
    "down_revision",
    "downgrade",
    "revision",
    "upgrade",
]


def upgrade() -> None:
    """Write nothing."""


def downgrade() -> None:
    """Delete nothing."""
