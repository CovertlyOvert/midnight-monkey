"""SQLAlchemy ORM models — Phase 1 subset of the full schema."""

from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from midnight_monkey.database import Base


class Source(Base):
    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    url: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    tier: Mapped[str] = mapped_column(String(1), nullable=False)  # A/B/C/D
    kind: Mapped[str] = mapped_column(Text, nullable=False)  # rss|github|pypi|npm|hf|stix|manual
    poll_minutes: Mapped[int] = mapped_column(Integer, default=360)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    documents: Mapped[list["RawDocument"]] = relationship(back_populates="source")


class RawDocument(Base):
    __tablename__ = "raw_documents"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id"), nullable=True)
    url: Mapped[str | None] = mapped_column(Text)
    canonical_url: Mapped[str | None] = mapped_column(Text)
    content_sha256: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    text_body: Mapped[str | None] = mapped_column(Text)
    meta: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    source: Mapped["Source | None"] = relationship(back_populates="documents")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="document")


class Framework(Base):
    __tablename__ = "frameworks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    family: Mapped[str] = mapped_column(Text, nullable=False)  # agentic_offense|ai_system_attack
    upstream_repo: Mapped[str | None] = mapped_column(Text, nullable=True)
    # All known repo URLs — original + forks + mirrors (preserved even after takedown)
    associated_repos: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    # Alternate names used in threat intel articles (e.g. artex-ai, artex-agent)
    aliases: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    status: Mapped[str] = mapped_column(Text, default="candidate")  # active|archived|withdrawn|candidate
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    indicators: Mapped[list["Indicator"]] = relationship(back_populates="framework")
    ttp_mappings: Mapped[list["TTPMapping"]] = relationship(back_populates="framework")


class CandidateFramework(Base):
    """Unknown tool names detected by the LLM during extraction.

    When the extraction LLM spots an offensive AI tool not in the frameworks table
    (checked against name + aliases), it records it here for human review.
    mention_count increments each time the same name is spotted again, so
    high-frequency candidates surface at the top of the review queue.
    """
    __tablename__ = "candidate_frameworks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    context: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_document_id: Mapped[int | None] = mapped_column(
        ForeignKey("raw_documents.id", ondelete="SET NULL"), nullable=True
    )
    mention_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    status: Mapped[str] = mapped_column(Text, nullable=False, default="pending")  # pending|approved|rejected
    approved_as_id: Mapped[int | None] = mapped_column(
        ForeignKey("frameworks.id", ondelete="SET NULL"), nullable=True
    )
    # Discovery metadata (migration 005)
    repo_url: Mapped[str | None] = mapped_column(Text, nullable=True)  # https://github.com/owner/repo
    best_source_tier: Mapped[str | None] = mapped_column(Text, nullable=True)  # best of A|B|C|D seen
    discovered_via: Mapped[str] = mapped_column(
        Text, nullable=False, default="llm_mention"
    )  # llm_mention|report_link|gold_set
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_candidate_frameworks_status", "status"),
    )


class Indicator(Base):
    __tablename__ = "indicators"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    class_: Mapped[str] = mapped_column("class", Text, nullable=False)  # fingerprint|campaign
    type: Mapped[str] = mapped_column(Text, nullable=False)  # ipv4|domain|url|sha256|...
    value: Mapped[str] = mapped_column(Text, nullable=False)
    value_norm: Mapped[str] = mapped_column(Text, nullable=False)
    framework_id: Mapped[int | None] = mapped_column(ForeignKey("frameworks.id"), nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(Text, default="candidate")  # candidate|published|rejected|revoked
    extraction_mode: Mapped[str | None] = mapped_column(Text, nullable=True)
    grounded: Mapped[bool] = mapped_column(Boolean, default=False)
    independent_sources: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    best_source_tier: Mapped[str | None] = mapped_column(Text, nullable=True)
    validators_passed: Mapped[bool] = mapped_column(Boolean, default=True)
    meta: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    framework: Mapped["Framework | None"] = relationship(back_populates="indicators")
    evidence: Mapped[list["Evidence"]] = relationship(
        primaryjoin="and_(Evidence.subject_table=='indicators', foreign(Evidence.subject_id)==Indicator.id)",
        viewonly=True,
    )
    corroborating_sources: Mapped[list["IndicatorSource"]] = relationship(back_populates="indicator")

    __table_args__ = (
        UniqueConstraint("type", "value_norm", "framework_id", name="uq_indicator_type_value_framework"),
        Index("ix_indicators_framework_status", "framework_id", "status"),
        Index("ix_indicators_confidence", "confidence"),
    )


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    subject_table: Mapped[str] = mapped_column(Text, nullable=False)
    subject_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    document_id: Mapped[int | None] = mapped_column(ForeignKey("raw_documents.id"), nullable=True)
    quote: Mapped[str | None] = mapped_column(Text, nullable=True)
    offset_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    offset_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model: Mapped[str | None] = mapped_column(Text, nullable=True)
    model_version: Mapped[str | None] = mapped_column(Text, nullable=True)

    document: Mapped["RawDocument | None"] = relationship(back_populates="evidence")

    # Polymorphic relationship helper (not a FK — subject_table+subject_id)
    @property
    def indicator(self) -> "Indicator | None":
        return None  # resolved at query time

    __table_args__ = (
        Index("ix_evidence_subject", "subject_table", "subject_id"),
    )


class TTPMapping(Base):
    __tablename__ = "ttp_mappings"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    framework_id: Mapped[int] = mapped_column(ForeignKey("frameworks.id"), nullable=False)
    matrix: Mapped[str] = mapped_column(Text, nullable=False)  # attack|atlas
    technique_id: Mapped[str] = mapped_column(Text, nullable=False)  # e.g. T1059, AML.T0043
    confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(Text, default="candidate")  # candidate|published|rejected

    framework: Mapped["Framework"] = relationship(back_populates="ttp_mappings")

    __table_args__ = (
        UniqueConstraint("framework_id", "matrix", "technique_id", name="uq_ttp_framework_matrix_technique"),
    )


class ReviewQueue(Base):
    __tablename__ = "review_queue"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    subject_table: Mapped[str] = mapped_column(Text, nullable=False)
    subject_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    decided_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    decision: Mapped[str | None] = mapped_column(Text, nullable=True)  # approve|reject|edit


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    prefix: Mapped[str] = mapped_column(Text, unique=True, nullable=False)  # first 8 chars after aif_
    key_hash: Mapped[str] = mapped_column(Text, nullable=False)  # sha256; never store plaintext
    scopes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    min_confidence_floor: Mapped[int] = mapped_column(Integer, default=0)
    rate_limit_per_min: Mapped[int] = mapped_column(Integer, default=120)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    usage: Mapped[list["ApiKeyUsage"]] = relationship(back_populates="api_key")


class ApiKeyUsage(Base):
    __tablename__ = "api_key_usage"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    key_id: Mapped[int] = mapped_column(ForeignKey("api_keys.id"), nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    path: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ip: Mapped[str | None] = mapped_column(INET, nullable=True)

    api_key: Mapped["ApiKey"] = relationship(back_populates="usage")

    __table_args__ = (
        Index("ix_api_key_usage_key_ts", "key_id", "ts"),
    )


class KeyRequest(Base):
    """Single-use email verification token for API key issuance.

    email is never stored in plaintext — only email_hash (sha256) is kept.
    token_hash is sha256 of the one-time token sent by email.
    Expires 15 minutes after creation; claimed_at is set when the key is issued.
    """
    __tablename__ = "key_requests"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    email_hash: Mapped[str] = mapped_column(Text, nullable=False)  # sha256(lower(email))
    token_hash: Mapped[str] = mapped_column(Text, unique=True, nullable=False)  # sha256 of one-time token
    scope_requested: Mapped[str] = mapped_column(Text, default="feed:read")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    ip: Mapped[str | None] = mapped_column(INET, nullable=True)

    __table_args__ = (
        Index("ix_key_requests_email_hash", "email_hash"),
        Index("ix_key_requests_expires_at", "expires_at"),
    )


class IndicatorSource(Base):
    """Cross-reference: which sources independently reported an indicator.

    One row per (indicator, source) pair. Populates the corroboration weight
    in the confidence scorer: an indicator seen in 3+ independent sources scores
    at the maximum corroboration band.
    """
    __tablename__ = "indicator_sources"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id"), nullable=False)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id"), nullable=True)
    document_id: Mapped[int | None] = mapped_column(ForeignKey("raw_documents.id"), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    evidence_quote: Mapped[str | None] = mapped_column(Text, nullable=True)

    indicator: Mapped["Indicator"] = relationship(back_populates="corroborating_sources")
    source: Mapped["Source | None"] = relationship()

    __table_args__ = (
        UniqueConstraint("indicator_id", "source_id", name="uq_indicator_source"),
        Index("ix_indicator_sources_indicator", "indicator_id"),
    )
