"""Store only the latest bounded device-reported WireGuard observation."""

import sqlalchemy as sa

from alembic import op

revision = "20261128_0005"
down_revision = "20261127_0004"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("devices", sa.Column("traffic_sample", sa.JSON(none_as_null=True), nullable=True))


def downgrade():
    op.drop_column("devices", "traffic_sample")
