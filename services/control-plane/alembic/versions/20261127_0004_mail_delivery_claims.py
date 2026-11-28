"""Bound mail delivery claims without holding SQL transactions during SMTP I/O."""

import sqlalchemy as sa

from alembic import op

revision = "20261127_0004"
down_revision = "20261127_0003"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("mail_messages", sa.Column("claimed_until", sa.Float(), nullable=True))


def downgrade():
    op.drop_column("mail_messages", "claimed_until")
