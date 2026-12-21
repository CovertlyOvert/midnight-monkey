"""Extraction pipeline: orchestrates deterministic → LLM → grounding → scoring → routing."""

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.collectors.mitre_loader import get_mitre_loader
from midnight_monkey.extraction.deterministic import ExtractedIndicator, extract_indicators
from midnight_monkey.extraction.llm_extractor import extract_with_llm, quality_filter_with_llm
from midnight_monkey.models.db import (
    CandidateFramework,
    Evidence,
    Framework,
    Indicator,
    RawDocument,
    ReviewQueue,
    TTPMapping,
)
from midnight_monkey.scoring.scorer import IndicatorForScoring, Scorer

logger = logging.getLogger(__name__)


class ExtractionPipeline:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.scorer = Scorer()
        self.mitre = get_mitre_loader()

    async def process_document(
        self,
        document_id: int,
        source_text: str,
        source_url: str,
        source_tier: str,
        framework: Framework | None = None,
    ) -> dict:
        """Full pipeline for one document. Returns stats."""
        stats: dict[str, Any] = {
            "document_id": document_id,
            "extracted": 0,
            "grounded": 0,
            "quality_gate_discards": 0,
            "published": 0,
            "queued": 0,
            "rejected": 0,
            "hallucination_rejects": 0,
            "ttps_found": 0,
            "new_candidates": 0,
            "sectors": [],
        }

        # Step 1: Deterministic extraction
        raw_indicators = extract_indicators(source_text)
        stats["extracted"] = len(raw_indicators)

        grounded = [i for i in raw_indicators if i.grounded and i.validators_passed]
        stats["grounded"] = len(grounded)

        if not grounded:
            return stats

        # Step 1.5: Haiku quality gate — filter false positives before the main LLM call
        kept = await quality_filter_with_llm(
            source_text=source_text,
            source_url=source_url,
            indicator_items=[(i.type, i.value) for i in grounded],
        )
        if kept is not None:
            before = len(grounded)
            grounded = [i for i in grounded if i.value in kept]
            stats["quality_gate_discards"] = before - len(grounded)

        if not grounded:
            return stats

        # Step 2: LLM extraction (TTP mapping + classification + tool discovery)
        llm_result = None
        if self.mitre.attack_technique_ids:  # only if MITRE is loaded
            # Build the known-frameworks set so the LLM skips already-tracked tools
            fw_res = await self.db.execute(select(Framework))
            all_frameworks = fw_res.scalars().all()
            known_names: set[str] = set()
            for fw in all_frameworks:
                known_names.add(fw.name.lower())
                for alias in (fw.aliases or []):
                    known_names.add(str(alias).lower())

            llm_result = await extract_with_llm(
                source_text=source_text,
                source_url=source_url,
                indicator_values=[i.value for i in grounded],
                valid_attack_ids=self.mitre.attack_technique_ids,
                valid_atlas_ids=self.mitre.atlas_technique_ids,
                known_framework_names=known_names,
            )

        # Step 2.5: Record unknown tool mentions as candidate frameworks
        if llm_result and llm_result.tool_mentions:
            for mention in llm_result.tool_mentions:
                added = await self._upsert_candidate_framework(
                    name=mention.name,
                    context=mention.context,
                    source_url=source_url,
                    document_id=document_id,
                )
                if added:
                    stats["new_candidates"] += 1
                    logger.info("New candidate framework detected: %s", mention.name)

        # Step 3: Build classification map from LLM results
        class_map: dict[str, str] = {}  # value → class
        quote_map: dict[str, str] = {}  # value → evidence_quote
        if llm_result:
            for cls in llm_result.classifications:
                class_map[cls.value] = cls.class_
                if cls.evidence_quote:
                    quote_map[cls.value] = cls.evidence_quote

        # Step 4: Score and route each indicator
        now = datetime.now(UTC)
        for ind in grounded:
            # All values are deterministically extracted — LLM only adds classification,
            # not extraction confidence, so mode stays regex_verbatim throughout.
            extraction_mode = "regex_verbatim"

            ifs = IndicatorForScoring(
                grounded=True,
                best_source_tier=source_tier,
                independent_sources=1,  # single document; corroboration added later
                extraction_mode=extraction_mode,
                last_seen=now,
                type=ind.type,
                validators_passed=ind.validators_passed,
            )
            score = self.scorer.score(ifs)

            # Determine class (use LLM if available, else default by type)
            ind_class = class_map.get(ind.value, ind.class_)

            # Upsert indicator
            db_ind = await self._upsert_indicator(
                framework_id=framework.id if framework else None,
                ind=ind,
                class_=ind_class,
                confidence=score,
                extraction_mode=extraction_mode,
                source_tier=source_tier,
                now=now,
            )

            # Save evidence
            quote = quote_map.get(ind.value)
            await self._save_evidence(
                subject_table="indicators",
                subject_id=db_ind.id,
                document_id=document_id,
                quote=quote,
                model=llm_result.model if llm_result else None,
            )

            # Route based on score
            if score >= 75:
                db_ind.status = "published"
                stats["published"] += 1
            elif score >= 50:
                db_ind.status = "candidate"
                await self._enqueue_review(
                    subject_table="indicators",
                    subject_id=db_ind.id,
                    reason=f"score={score} (50-74: review required)",
                )
                stats["queued"] += 1
            else:
                db_ind.status = "candidate"
                stats["rejected"] += 1

        # Step 5: Store TTP mappings
        if llm_result and framework:
            for ttp in llm_result.ttp_mappings:
                db_ttp = await self._upsert_ttp(framework.id, ttp.matrix, ttp.technique_id, ttp.confidence)
                await self._save_evidence(
                    subject_table="ttp_mappings",
                    subject_id=db_ttp.id,
                    document_id=document_id,
                    quote=ttp.evidence_quote,
                    model=llm_result.model,
                )
                # Auto-publish TTP mappings from high-tier sources
                if ttp.confidence >= 75:
                    db_ttp.status = "published"
                else:
                    await self._enqueue_review("ttp_mappings", db_ttp.id, f"ttp confidence={ttp.confidence}")
            stats["ttps_found"] = len(llm_result.ttp_mappings)

        # Step 6: Persist sectors identified by LLM into document meta
        if llm_result and llm_result.sectors:
            result = await self.db.execute(select(RawDocument).where(RawDocument.id == document_id))
            doc = result.scalar_one_or_none()
            if doc:
                meta = dict(doc.meta or {})
                meta["sectors"] = llm_result.sectors
                doc.meta = meta
            stats["sectors"] = llm_result.sectors

        await self.db.flush()
        return stats

    async def _upsert_indicator(
        self,
        framework_id: int | None,
        ind: ExtractedIndicator,
        class_: str,
        confidence: int,
        extraction_mode: str,
        source_tier: str,
        now: datetime,
    ) -> Indicator:
        result = await self.db.execute(
            select(Indicator).where(
                Indicator.type == ind.type,
                Indicator.value_norm == ind.value_norm,
                Indicator.framework_id == framework_id,
            )
        )
        existing = result.scalar_one_or_none()
        if existing:
            existing.last_seen = now
            existing.confidence = max(existing.confidence or 0, confidence)
            # Update tier if we now have a better source
            tier_rank = {"A": 4, "B": 3, "C": 2, "D": 1}
            if tier_rank.get(source_tier, 0) > tier_rank.get(existing.best_source_tier or "D", 0):
                existing.best_source_tier = source_tier
            return existing

        new_ind = Indicator(
            class_=class_,
            type=ind.type,
            value=ind.value,
            value_norm=ind.value_norm,
            framework_id=framework_id,
            first_seen=now,
            last_seen=now,
            confidence=confidence,
            status="candidate",
            extraction_mode=extraction_mode,
            grounded=True,
            independent_sources=1,
            best_source_tier=source_tier,
            validators_passed=ind.validators_passed,
        )
        self.db.add(new_ind)
        await self.db.flush()
        return new_ind

    async def _upsert_ttp(
        self, framework_id: int, matrix: str, technique_id: str, confidence: int
    ) -> TTPMapping:
        result = await self.db.execute(
            select(TTPMapping).where(
                TTPMapping.framework_id == framework_id,
                TTPMapping.matrix == matrix,
                TTPMapping.technique_id == technique_id,
            )
        )
        existing = result.scalar_one_or_none()
        if existing:
            existing.confidence = max(existing.confidence or 0, confidence)
            return existing

        new_ttp = TTPMapping(
            framework_id=framework_id,
            matrix=matrix,
            technique_id=technique_id,
            confidence=confidence,
            status="candidate",
        )
        self.db.add(new_ttp)
        await self.db.flush()
        return new_ttp

    async def _save_evidence(
        self,
        subject_table: str,
        subject_id: int,
        document_id: int,
        quote: str | None,
        model: str | None,
    ) -> None:
        ev = Evidence(
            subject_table=subject_table,
            subject_id=subject_id,
            document_id=document_id,
            quote=quote,
            model=model,
        )
        self.db.add(ev)

    async def _upsert_candidate_framework(
        self,
        name: str,
        context: str,
        source_url: str,
        document_id: int,
    ) -> bool:
        """Insert or increment mention_count for a candidate framework. Returns True on first insert."""
        from sqlalchemy import func as sqlfunc
        result = await self.db.execute(
            select(CandidateFramework).where(
                sqlfunc.lower(CandidateFramework.name) == name.lower()
            )
        )
        existing = result.scalar_one_or_none()
        now = datetime.now(UTC)
        if existing:
            existing.mention_count += 1
            existing.last_seen = now
            if not existing.context and context:
                existing.context = context
            return False
        self.db.add(CandidateFramework(
            name=name,
            context=context,
            source_url=source_url,
            source_document_id=document_id,
            mention_count=1,
            first_seen=now,
            last_seen=now,
            status="pending",
        ))
        return True

    async def _enqueue_review(self, subject_table: str, subject_id: int, reason: str) -> None:
        # Only enqueue if not already queued
        result = await self.db.execute(
            select(ReviewQueue).where(
                ReviewQueue.subject_table == subject_table,
                ReviewQueue.subject_id == subject_id,
                ReviewQueue.decision.is_(None),
            )
        )
        if result.scalar_one_or_none() is None:
            self.db.add(ReviewQueue(
                subject_table=subject_table,
                subject_id=subject_id,
                reason=reason,
            ))
