"""Initial schema — Phase 1

Revision ID: 001
Revises:
Create Date: 2024-01-01 00:00:00.000000
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB

revision: str = "001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "sources",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("url", sa.Text(), unique=True, nullable=False),
        sa.Column("tier", sa.String(1), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("poll_minutes", sa.Integer(), server_default="360"),
        sa.Column("enabled", sa.Boolean(), server_default="true"),
    )

    op.create_table(
        "raw_documents",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("sources.id"), nullable=True),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("canonical_url", sa.Text(), nullable=True),
        sa.Column("content_sha256", sa.Text(), unique=True, nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("text_body", sa.Text(), nullable=True),
        sa.Column("meta", JSONB(), nullable=True),
    )

    op.create_table(
        "frameworks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("slug", sa.Text(), unique=True, nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("family", sa.Text(), nullable=False),
        sa.Column("upstream_repo", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), server_default="candidate"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
    )

    op.create_table(
        "indicators",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("class", sa.Text(), nullable=False),
        sa.Column("type", sa.Text(), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("value_norm", sa.Text(), nullable=False),
        sa.Column("framework_id", sa.Integer(), sa.ForeignKey("frameworks.id"), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("status", sa.Text(), server_default="candidate"),
        sa.Column("extraction_mode", sa.Text(), nullable=True),
        sa.Column("grounded", sa.Boolean(), server_default="false"),
        sa.UniqueConstraint("type", "value_norm", "framework_id", name="uq_indicator_type_value_framework"),
    )
    op.create_index("ix_indicators_framework_status", "indicators", ["framework_id", "status"])
    op.create_index("ix_indicators_confidence", "indicators", ["confidence"])

    op.create_table(
        "evidence",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("subject_table", sa.Text(), nullable=False),
        sa.Column("subject_id", sa.BigInteger(), nullable=False),
        sa.Column("document_id", sa.BigInteger(), sa.ForeignKey("raw_documents.id"), nullable=True),
        sa.Column("quote", sa.Text(), nullable=True),
        sa.Column("offset_start", sa.Integer(), nullable=True),
        sa.Column("offset_end", sa.Integer(), nullable=True),
        sa.Column("model", sa.Text(), nullable=True),
        sa.Column("model_version", sa.Text(), nullable=True),
    )
    op.create_index("ix_evidence_subject", "evidence", ["subject_table", "subject_id"])

    op.create_table(
        "ttp_mappings",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("framework_id", sa.Integer(), sa.ForeignKey("frameworks.id"), nullable=False),
        sa.Column("matrix", sa.Text(), nullable=False),
        sa.Column("technique_id", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("status", sa.Text(), server_default="candidate"),
        sa.UniqueConstraint("framework_id", "matrix", "technique_id", name="uq_ttp_framework_matrix_technique"),
    )

    op.create_table(
        "review_queue",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("subject_table", sa.Text(), nullable=False),
        sa.Column("subject_id", sa.BigInteger(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("decided_by", sa.Text(), nullable=True),
        sa.Column("decision", sa.Text(), nullable=True),
    )

    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("prefix", sa.Text(), unique=True, nullable=False),
        sa.Column("key_hash", sa.Text(), nullable=False),
        sa.Column("scopes", ARRAY(sa.Text()), nullable=False, server_default="{}"),
        sa.Column("min_confidence_floor", sa.Integer(), server_default="0"),
        sa.Column("rate_limit_per_min", sa.Integer(), server_default="120"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "api_key_usage",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("key_id", sa.Integer(), sa.ForeignKey("api_keys.id"), nullable=False),
        sa.Column("ts", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("path", sa.Text(), nullable=True),
        sa.Column("status", sa.Integer(), nullable=True),
        sa.Column("ip", INET(), nullable=True),
    )
    op.create_index("ix_api_key_usage_key_ts", "api_key_usage", ["key_id", "ts"])


def downgrade() -> None:
    op.drop_table("api_key_usage")
    op.drop_table("api_keys")
    op.drop_table("review_queue")
    op.drop_table("ttp_mappings")
    op.drop_table("evidence")
    op.drop_index("ix_indicators_confidence")
    op.drop_index("ix_indicators_framework_status")
    op.drop_table("indicators")
    op.drop_table("frameworks")
    op.drop_table("raw_documents")
    op.drop_table("sources")
