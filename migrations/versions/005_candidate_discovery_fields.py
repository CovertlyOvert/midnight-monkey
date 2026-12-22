"""Add discovery fields to candidate_frameworks

Revision ID: 005
Revises: 004
Create Date: 2026-12-22
"""

import sqlalchemy as sa
from alembic import op

revision = "005"
down_revision = "004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("candidate_frameworks", sa.Column("repo_url", sa.Text, nullable=True))
    op.add_column("candidate_frameworks", sa.Column("best_source_tier", sa.Text, nullable=True))
    op.add_column(
        "candidate_frameworks",
        sa.Column("discovered_via", sa.Text, nullable=False, server_default="llm_mention"),
    )
    op.add_column(
        "candidate_frameworks", sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("candidate_frameworks", sa.Column("review_note", sa.Text, nullable=True))
    # One candidate per repo (case-insensitive); NULLs are not constrained.
    op.create_index(
        "ix_candidate_frameworks_repo_lower",
        "candidate_frameworks",
        [sa.text("LOWER(repo_url)")],
        unique=True,
        postgresql_where=sa.text("repo_url IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_candidate_frameworks_repo_lower", "candidate_frameworks")
    op.drop_column("candidate_frameworks", "review_note")
    op.drop_column("candidate_frameworks", "reviewed_at")
    op.drop_column("candidate_frameworks", "discovered_via")
    op.drop_column("candidate_frameworks", "best_source_tier")
    op.drop_column("candidate_frameworks", "repo_url")
