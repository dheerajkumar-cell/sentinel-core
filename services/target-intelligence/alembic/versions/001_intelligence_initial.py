"""intelligence initial schema

Revision ID: 001_intelligence
Revises:
Create Date: 2026-07-21
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "001_intelligence"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SCHEMA = "intelligence"


def upgrade() -> None:
    op.execute(sa.text(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}"))

    op.create_table(
        "organizations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=512), nullable=True),
        sa.Column("country", sa.String(length=64), nullable=True),
        sa.Column("brand_names", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("known_domains", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("known_asns", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("known_ip_ranges", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("company_metadata", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        schema=SCHEMA,
    )

    op.create_table(
        "targets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("value", sa.String(length=1024), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey(f"{SCHEMA}.organizations.id"), nullable=True),
        sa.Column("organization_name", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        schema=SCHEMA,
    )
    op.create_index("ix_targets_value", "targets", ["value"], schema=SCHEMA)
    op.create_index("ix_targets_kind", "targets", ["kind"], schema=SCHEMA)

    op.create_table(
        "intelligence_jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), sa.ForeignKey(f"{SCHEMA}.targets.id"), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column("confidence_score", sa.Float(), nullable=True),
        sa.Column("profile", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        schema=SCHEMA,
    )
    op.create_index("ix_intelligence_jobs_target_id", "intelligence_jobs", ["target_id"], schema=SCHEMA)
    op.create_index("ix_intelligence_jobs_status", "intelligence_jobs", ["status"], schema=SCHEMA)

    for table, cols in (
        ("asns", [("asn", sa.Integer())]),
        ("certificates", []),
        ("dns_records", []),
        ("metadata_records", []),
    ):
        columns = [
            sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
            sa.Column("job_id", postgresql.UUID(as_uuid=True), sa.ForeignKey(f"{SCHEMA}.intelligence_jobs.id"), nullable=False),
            sa.Column("payload", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        ]
        for name, col in cols:
            columns.insert(2, sa.Column(name, col, nullable=True))
        op.create_table(table, *columns, schema=SCHEMA)
        op.create_index(f"ix_{table}_job_id", table, ["job_id"], schema=SCHEMA)

    op.create_table(
        "related_domains",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("job_id", postgresql.UUID(as_uuid=True), sa.ForeignKey(f"{SCHEMA}.intelligence_jobs.id"), nullable=False),
        sa.Column("domain", sa.String(length=1024), nullable=False),
        schema=SCHEMA,
    )
    op.create_index("ix_related_domains_job_id", "related_domains", ["job_id"], schema=SCHEMA)
    op.create_index("ix_related_domains_domain", "related_domains", ["domain"], schema=SCHEMA)


def downgrade() -> None:
    for table in (
        "related_domains",
        "metadata_records",
        "dns_records",
        "certificates",
        "asns",
        "intelligence_jobs",
        "targets",
        "organizations",
    ):
        op.drop_table(table, schema=SCHEMA)
