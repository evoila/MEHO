# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Create ``webauthn_credentials`` and ``webauthn_challenges``.

Revision ID: 0212
Revises: 0211
Create Date: 2026-12-17

A person can add approval passkeys on the account page. MEHO stores only
the public part of each passkey in ``webauthn_credentials``: the person and
tenant it belongs to, the credential id the browser names it by, the public
key, the signature counter, the transports, a label the person chose, the
authenticator model id (``aaguid``) and three times (added, last used,
removed). No private key ever reaches MEHO.

``webauthn_challenges`` holds the random challenges MEHO hands out. Each is
for one person in one tenant, for one purpose (``register`` or
``approve``), runs out at ``expires_at`` and works once (``consumed_at``).
An ``approve`` challenge must name the request it approves
(``binding_hash``).

Both tables are new and empty, so the migration changes no behaviour on its
own. ``downgrade()`` drops the indexes and the tables.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0212"
down_revision: str | None = "0211"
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

_CREDENTIALS = "webauthn_credentials"
_CHALLENGES = "webauthn_challenges"
_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    """Create both tables and their indexes."""
    op.create_table(
        _CREDENTIALS,
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("user_sub", sa.Text(), nullable=False),
        sa.Column("credential_id", sa.LargeBinary(), nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), nullable=False),
        sa.Column("transports", _JSON, nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("aaguid", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        # A credential id names one passkey everywhere: the same id in a
        # second tenant or for a second person is refused.
        sa.UniqueConstraint("credential_id", name="webauthn_credentials_credential_id_key"),
        sa.CheckConstraint("sign_count >= 0", name="ck_webauthn_credentials_sign_count"),
    )
    op.create_index("webauthn_credentials_tenant_id_idx", _CREDENTIALS, ["tenant_id"])
    op.create_index("webauthn_credentials_user_sub_idx", _CREDENTIALS, ["user_sub"])

    op.create_table(
        _CHALLENGES,
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("user_sub", sa.Text(), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("challenge_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("binding_hash", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("challenge_bytes", name="webauthn_challenges_challenge_bytes_key"),
        sa.CheckConstraint(
            "purpose IN ('register', 'approve')", name="ck_webauthn_challenges_purpose"
        ),
        sa.CheckConstraint(
            "purpose <> 'approve' OR binding_hash IS NOT NULL",
            name="ck_webauthn_challenges_approve_binding",
        ),
    )
    op.create_index("webauthn_challenges_tenant_user_idx", _CHALLENGES, ["tenant_id", "user_sub"])


def downgrade() -> None:
    """Drop the indexes, then the tables."""
    op.drop_index("webauthn_challenges_tenant_user_idx", table_name=_CHALLENGES)
    op.drop_table(_CHALLENGES)
    op.drop_index("webauthn_credentials_user_sub_idx", table_name=_CREDENTIALS)
    op.drop_index("webauthn_credentials_tenant_id_idx", table_name=_CREDENTIALS)
    op.drop_table(_CREDENTIALS)
