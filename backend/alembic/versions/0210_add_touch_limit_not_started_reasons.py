# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Two more reasons why a passkey touch did not start.

Revision ID: 0210
Revises: 0209
Create Date: 2026-12-15

The CHECK ``ck_approval_presence_failed_start_reason`` of
``approval_presence_failed_start`` takes two more texts in ``reason``:

* ``not_started_counter_unavailable`` -- MEHO could not count the start of
  the touch for the person, so it did not start it;
* ``not_started_rate_limited`` -- the person is over the limit on started
  touches.

The CHECK only gets wider, so every existing row stays valid, and a MEHO
release from before this migration keeps working on the table: it writes
only the two reasons it knows.

``downgrade()`` first deletes the rows with one of the two new reasons,
because the narrower CHECK refuses them. Such a row is a short note for
one console session and one waiting request. Without it, an approve
without a passkey records no touch that was tried. Then it puts the CHECK
of migration ``0207`` back.

The reasons are written out here, not imported from the models, so the
migration keeps working when the models change later.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0210"
down_revision: str | None = "0209"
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
_CONSTRAINT = "ck_approval_presence_failed_start_reason"

#: The two reasons migration ``0207`` allowed.
_REASONS_BEFORE: tuple[str, ...] = (
    "not_started_keycloak_unavailable",
    "not_started_not_configured",
)

#: The two reasons of the limit on started touches.
_REASONS_OF_THE_LIMIT: tuple[str, ...] = (
    "not_started_counter_unavailable",
    "not_started_rate_limited",
)


def _check_in(values: tuple[str, ...]) -> str:
    """Render ``reason IN ('a', 'b', ...)`` for the CHECK."""
    quoted = ", ".join(f"'{value}'" for value in values)
    return f"reason IN ({quoted})"


def upgrade() -> None:
    """Widen the CHECK to the two reasons of the limit on started touches."""
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.drop_constraint(_CONSTRAINT, type_="check")
        batch_op.create_check_constraint(
            _CONSTRAINT, _check_in((*_REASONS_BEFORE, *_REASONS_OF_THE_LIMIT))
        )


def downgrade() -> None:
    """Delete the rows with a new reason, then narrow the CHECK back."""
    table = sa.table(_TABLE, sa.column("reason", sa.Text()))
    op.execute(sa.delete(table).where(table.c.reason.in_(_REASONS_OF_THE_LIMIT)))
    with op.batch_alter_table(_TABLE) as batch_op:
        batch_op.drop_constraint(_CONSTRAINT, type_="check")
        batch_op.create_check_constraint(_CONSTRAINT, _check_in(_REASONS_BEFORE))
