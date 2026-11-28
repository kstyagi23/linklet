"""Bind verification, bootstrap-token issuers, and audit actors to tenant memberships."""

from alembic import op

revision = "20261127_0002"
down_revision = "20261127_0001"
branch_labels = None
depends_on = None

CONSTRAINTS = (
    ("email_verifications", "user_id", "fk_verification_membership"),
    ("worker_registration_tokens", "issued_by", "fk_worker_token_membership"),
    ("audit_events", "actor_user_id", "fk_audit_actor_membership"),
)


def upgrade():
    for table, column, name in CONSTRAINTS:
        with op.batch_alter_table(table) as batch:
            batch.create_foreign_key(
                name, "memberships", [column, "organization_id"], ["user_id", "organization_id"]
            )


def downgrade():
    for table, _column, name in reversed(CONSTRAINTS):
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(name, type_="foreignkey")
