"""Add enrichment columns to indicators table

Revision ID: 004
Revises: 003
Create Date: 2026-12-12
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "004"
down_revision = "003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("indicators", sa.Column("independent_sources", sa.Integer, nullable=False, server_default="1"))
    op.add_column("indicators", sa.Column("best_source_tier", sa.Text, nullable=True))
    op.add_column("indicators", sa.Column("validators_passed", sa.Boolean, nullable=False, server_default="true"))
    op.add_column("indicators", sa.Column("meta", JSONB, nullable=True))

    # Backfill best_source_tier from the evidence → document relationship
    op.execute("""
        UPDATE indicators i
        SET best_source_tier = sub.tier
        FROM (
            SELECT DISTINCT ON (ev.subject_id)
                ev.subject_id AS ind_id,
                CASE
                    WHEN rd.meta->>'kind' IN ('github_repo','github_release','github_readme','github_issue','github_advisory') THEN 'A'
                    WHEN rd.meta->>'source_tier' IS NOT NULL THEN rd.meta->>'source_tier'
                    ELSE 'C'
                END AS tier
            FROM evidence ev
            JOIN raw_documents rd ON rd.id = ev.document_id
            WHERE ev.subject_table = 'indicators'
            ORDER BY ev.subject_id, rd.fetched_at DESC
        ) sub
        WHERE i.id = sub.ind_id
          AND i.best_source_tier IS NULL
    """)


def downgrade() -> None:
    op.drop_column("indicators", "meta")
    op.drop_column("indicators", "validators_passed")
    op.drop_column("indicators", "best_source_tier")
    op.drop_column("indicators", "independent_sources")
