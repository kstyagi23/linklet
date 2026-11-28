"""Persist offline-launcher default owner and local-worker ownership bindings."""

import sqlalchemy as sa

from alembic import op

revision = "20261128_0006"
down_revision = "20261128_0005"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "launcher_registry",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("lock_version", sa.Integer(), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_launcher_registry_singleton"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.bulk_insert(
        sa.table(
            "launcher_registry",
            sa.column("id", sa.Integer()),
            sa.column("lock_version", sa.Integer()),
        ),
        [{"id": 1, "lock_version": 0}],
    )
    op.create_table(
        "launcher_default_admins",
        sa.Column("organization_id", sa.String(36), nullable=False),
        sa.Column("user_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.Column("mfa_setup_file", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("organization_id"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(
            ["user_id", "organization_id"],
            ["memberships.user_id", "memberships.organization_id"],
            name="fk_launcher_admin_membership",
        ),
    )
    op.create_index(
        "uq_vpn_launcher_worker", "vpns", ["id", "worker_id", "organization_id"], unique=True
    )
    op.create_table(
        "launcher_workers",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("organization_id", sa.String(36), nullable=False),
        sa.Column("instance_id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("worker_id", sa.String(36), nullable=True),
        sa.Column("vpn_id", sa.String(36), nullable=True),
        sa.Column("registration_token_id", sa.String(36), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "organization_id"),
        sa.UniqueConstraint("instance_id"),
        sa.UniqueConstraint("worker_id"),
        sa.UniqueConstraint("vpn_id"),
        sa.UniqueConstraint("registration_token_id"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(
            ["worker_id", "organization_id"], ["workers.id", "workers.organization_id"]
        ),
        sa.ForeignKeyConstraint(
            ["registration_token_id", "organization_id"],
            ["worker_registration_tokens.id", "worker_registration_tokens.organization_id"],
        ),
        sa.ForeignKeyConstraint(
            ["vpn_id", "worker_id", "organization_id"],
            ["vpns.id", "vpns.worker_id", "vpns.organization_id"],
            name="fk_launcher_gateway_worker",
        ),
        sa.CheckConstraint(
            "vpn_id IS NULL OR worker_id IS NOT NULL", name="ck_launcher_gateway_requires_worker"
        ),
    )
    op.create_index("ix_launcher_workers_organization_id", "launcher_workers", ["organization_id"])


def downgrade():
    op.drop_index("ix_launcher_workers_organization_id", table_name="launcher_workers")
    op.drop_table("launcher_workers")
    op.drop_index("uq_vpn_launcher_worker", table_name="vpns")
    op.drop_table("launcher_default_admins")
    op.drop_table("launcher_registry")
