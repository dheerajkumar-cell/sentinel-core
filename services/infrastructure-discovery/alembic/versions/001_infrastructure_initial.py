"""infrastructure initial schema

Revision ID: 001_infrastructure
Revises:
Create Date: 2026-07-22
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "001_infrastructure"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SCHEMA = "infrastructure"


def upgrade() -> None:
    op.execute(sa.text(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"))

    op.create_table(
        "targets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("value", sa.String(length=1024), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("organization_name", sa.String(length=512), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        schema=SCHEMA,
    )
    op.create_index("ix_infrastructure_targets_value", "targets", ["value"], schema=SCHEMA)
    op.create_index("ix_infrastructure_targets_kind", "targets", ["kind"], schema=SCHEMA)

    op.create_table(
        "infrastructure_jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "target_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey(f"{SCHEMA}.targets.id"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("progress", sa.Float(), nullable=False, server_default="0"),
        sa.Column(
            "input_payload",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "result",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_infrastructure_jobs_status",
        "infrastructure_jobs",
        ["status"],
        schema=SCHEMA,
    )
    op.create_index(
        "ix_infrastructure_jobs_target_id",
        "infrastructure_jobs",
        ["target_id"],
        schema=SCHEMA,
    )

    op.create_table(
        "infrastructure_assets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "job_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey(f"{SCHEMA}.infrastructure_jobs.id"),
            nullable=False,
        ),
        sa.Column("asset_id", sa.String(length=128), nullable=False),
        sa.Column("hostname", sa.String(length=1024), nullable=False),
        sa.Column(
            "payload",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_infrastructure_assets_job_id",
        "infrastructure_assets",
        ["job_id"],
        schema=SCHEMA,
    )
    op.create_index(
        "ix_infrastructure_assets_asset_id",
        "infrastructure_assets",
        ["asset_id"],
        schema=SCHEMA,
    )
    op.create_index(
        "ix_infrastructure_assets_hostname",
        "infrastructure_assets",
        ["hostname"],
        schema=SCHEMA,
    )


def downgrade() -> None:
    op.drop_table("infrastructure_assets", schema=SCHEMA)
    op.drop_table("infrastructure_jobs", schema=SCHEMA)
    op.drop_table("targets", schema=SCHEMA)
