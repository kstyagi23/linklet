"""Record delivered snapshots and conservative worker revocation lease horizons."""

import sqlalchemy as sa

from alembic import op

revision = "20261127_0003"
down_revision = "20261127_0002"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("worker_snapshots", sa.Column("delivered_at", sa.Float(), nullable=True))
    op.add_column("workers", sa.Column("last_offered_lease_until", sa.Float(), nullable=True))
    op.add_column("workers", sa.Column("enforcement_deadline", sa.Float(), nullable=True))


def downgrade():
    op.drop_column("workers", "enforcement_deadline")
    op.drop_column("workers", "last_offered_lease_until")
    op.drop_column("worker_snapshots", "delivered_at")
