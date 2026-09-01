"""Add severity, category, read_at columns for in-app notifications.

Revision ID: 003_in_app
Revises: (previous)
"""

from alembic import op
import sqlalchemy as sa

revision = "003_in_app"
down_revision = "001_notifications"
branch_labels = None
depends_on = None

SCHEMA = "notifications"


def upgrade() -> None:
    op.add_column(
        "notifications",
        sa.Column("severity", sa.String(32), nullable=False, server_default="info"),
        schema=SCHEMA,
    )
    op.add_column(
        "notifications",
        sa.Column("category", sa.String(64), nullable=True),
        schema=SCHEMA,
    )
    op.add_column(
        "notifications",
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_notifications_severity",
        "notifications",
        ["severity"],
        schema=SCHEMA,
    )
    op.create_index(
        "ix_notifications_category",
        "notifications",
        ["category"],
        schema=SCHEMA,
    )
    op.create_index(
        "ix_notifications_read_at",
        "notifications",
        ["read_at"],
        schema=SCHEMA,
    )


def downgrade() -> None:
    op.drop_index("ix_notifications_read_at", table_name="notifications", schema=SCHEMA)
    op.drop_index("ix_notifications_category", table_name="notifications", schema=SCHEMA)
    op.drop_index("ix_notifications_severity", table_name="notifications", schema=SCHEMA)
    op.drop_column("notifications", "read_at", schema=SCHEMA)
    op.drop_column("notifications", "category", schema=SCHEMA)
    op.drop_column("notifications", "severity", schema=SCHEMA)
