"""Add aliases/associated_repos to frameworks; add candidate_frameworks table

Revision ID: 003
Revises: 002
Create Date: 2026-12-12
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "003"
down_revision = "002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # aliases: known alternate names for the framework (ARTEX, artex-ai, artex-agent)
    op.add_column("frameworks", sa.Column("aliases", JSONB, nullable=False, server_default="[]"))
    # associated_repos: all known repo URLs — original + forks + mirrors (even post-takedown)
    op.add_column("frameworks", sa.Column("associated_repos", JSONB, nullable=False, server_default="[]"))

    op.create_table(
        "candidate_frameworks",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("context", sa.Text, nullable=True),
        sa.Column("source_url", sa.Text, nullable=True),
        sa.Column("source_document_id", sa.BigInteger,
                  sa.ForeignKey("raw_documents.id", ondelete="SET NULL"), nullable=True),
        sa.Column("mention_count", sa.Integer, nullable=False, server_default="1"),
        sa.Column("first_seen", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("last_seen", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("status", sa.Text, nullable=False, server_default="'pending'"),
        sa.Column("approved_as_id", sa.Integer,
                  sa.ForeignKey("frameworks.id", ondelete="SET NULL"), nullable=True),
    )
    # Case-insensitive unique index — ARTEX and artex are the same candidate
    op.create_index(
        "ix_candidate_frameworks_name_lower",
        "candidate_frameworks",
        [sa.text("LOWER(name)")],
        unique=True,
    )
    op.create_index("ix_candidate_frameworks_status", "candidate_frameworks", ["status"])


def downgrade() -> None:
    op.drop_index("ix_candidate_frameworks_status", "candidate_frameworks")
    op.drop_index("ix_candidate_frameworks_name_lower", "candidate_frameworks")
    op.drop_table("candidate_frameworks")
    op.drop_column("frameworks", "associated_repos")
    op.drop_column("frameworks", "aliases")
