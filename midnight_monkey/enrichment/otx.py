"""AlienVault OTX corroboration enricher.

Looks up each indicator in OTX and increments independent_sources when the IOC
appears in one or more OTX Pulses.  OTX free tier: ~10 000 req/month.  We stay
well under by caching results (meta.otx_last_checked) and skipping already-
checked indicators on re-runs.

Type coverage:
  sha256 / sha1 / md5  → /indicators/file/{hash}/general
  ipv4 / ipv6          → /indicators/IPv4|IPv6/{addr}/general
  domain               → /indicators/domain/{domain}/general
  url                  → /indicators/url/{b64}/url_list  (OTX v1 URL endpoint)
  cve                  → /indicators/CVE/{cve}/general
  package / docker     → skipped (OTX does not index these)
"""

import asyncio
import base64
import logging
import os
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import DateTime, select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.models.db import Indicator
from midnight_monkey.scoring.scorer import IndicatorForScoring, Scorer

logger = logging.getLogger(__name__)

_OTX_BASE = "https://otx.alienvault.com/api/v1"
_RECHECK_DAYS = 7          # re-check indicators older than this
_CONCURRENCY = 4            # parallel requests (keep OTX happy on free tier)
_RATE_SLEEP = 0.3           # seconds between each request slot


def _otx_path(type_: str, value: str) -> str | None:
    """Return the OTX v1 path for the given indicator type, or None to skip."""
    t = type_.lower()
    if t in ("sha256", "sha1", "md5"):
        return f"/indicators/file/{value}/general"
    if t == "ipv4":
        return f"/indicators/IPv4/{value}/general"
    if t == "ipv6":
        return f"/indicators/IPv6/{value}/general"
    if t == "domain":
        return f"/indicators/domain/{value}/general"
    if t == "url":
        # OTX URL endpoint returns 400 for most valid URLs; skip to save quota.
    if t == "cve":
        return f"/indicators/CVE/{value}/general"
    return None  # url, package, docker → skip


def _pulse_count(data: dict, type_: str) -> int:
    """Extract pulse count from OTX response (handles slight schema differences)."""
    if type_.lower() == "url":
        # url_list endpoint returns {"url_list": [...]}
        return len(data.get("url_list", []))
    return data.get("pulse_info", {}).get("count", 0)


class OTXEnricher:
    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("OTX_API_KEY", "")
        if not self.api_key:
            raise ValueError("OTX_API_KEY not set — cannot initialise enricher")
        self.scorer = Scorer()
        self._sem = asyncio.Semaphore(_CONCURRENCY)

    async def _get(self, client: httpx.AsyncClient, path: str) -> dict | None:
        async with self._sem:
            await asyncio.sleep(_RATE_SLEEP)
            try:
                resp = await client.get(
                    f"{_OTX_BASE}{path}",
                    headers={"X-OTX-API-KEY": self.api_key},
                    timeout=10,
                )
                if resp.status_code == 404:
                    return {}   # indicator not found in OTX → 0 pulses
                resp.raise_for_status()
                return resp.json()
            except Exception as exc:
                logger.warning("OTX lookup failed for %s: %s", path, exc)
                return None     # None → skip update for this indicator

    async def enrich(
        self,
        db: AsyncSession,
        limit: int = 300,
        only_published: bool = False,
        force: bool = False,
    ) -> dict:
        """Enrich up to `limit` indicators not yet checked (or stale).

        Returns stats dict: {checked, otx_hits, promoted, skipped_type, errors}.
        """
        stats = dict(checked=0, otx_hits=0, promoted=0, skipped_type=0, errors=0)

        cutoff = datetime.now(UTC) - timedelta(days=_RECHECK_DAYS)
        q = select(Indicator)
        if only_published:
            q = q.where(Indicator.status == "published")
        if not force:
            # Skip indicators checked recently — compare ISO string from JSONB to ISO cutoff string
            cutoff_str = cutoff.isoformat()
            q = q.where(
                (Indicator.meta["otx_last_checked"].as_string().cast(DateTime(timezone=True)) < cutoff)
                | (Indicator.meta.is_(None))
                | (Indicator.meta["otx_last_checked"].is_(None))
            )
        q = q.limit(limit)
        result = await db.execute(q)
        indicators = result.scalars().all()

        async with httpx.AsyncClient() as client:
            tasks = [self._enrich_one(client, db, ind, stats) for ind in indicators]
            await asyncio.gather(*tasks)

        await db.flush()
        return stats

    async def _enrich_one(
        self,
        client: httpx.AsyncClient,
        db: AsyncSession,
        ind: Indicator,
        stats: dict,
    ) -> None:
        path = _otx_path(ind.type, ind.value)
        if path is None:
            stats["skipped_type"] += 1
            return

        data = await self._get(client, path)
        now = datetime.now(UTC)

        # Always stamp last-checked, even on failure, to avoid hammering
        meta = dict(ind.meta or {})
        meta["otx_last_checked"] = now.isoformat()

        if data is None:
            stats["errors"] += 1
            ind.meta = meta
            return

        pulse_count = _pulse_count(data, ind.type)
        meta["otx_pulse_count"] = pulse_count
        if data.get("pulse_info", {}).get("pulses"):
            # Store first pulse name + tags as lightweight context
            first = data["pulse_info"]["pulses"][0]
            meta["otx_pulse_name"] = first.get("name", "")[:120]
            meta["otx_tags"] = first.get("tags", [])[:8]

        stats["checked"] += 1
        ind.meta = meta

        # Require ≥2 pulses — single-pulse OTX entries are often low-quality lists
        if pulse_count < 2:
            return

        stats["otx_hits"] += 1
        logger.info("OTX hit: %s %s — %d pulse(s)", ind.type, ind.value[:40], pulse_count)

        # Corroboration: treat OTX presence as one independent source.
        # Only increment if not already counted (idempotent).
        already_counted = meta.get("otx_corroborated", False)
        if not already_counted:
            ind.independent_sources = (ind.independent_sources or 1) + 1
            meta["otx_corroborated"] = True
            ind.meta = meta

            # Recalculate confidence
            ifs = IndicatorForScoring(
                grounded=True,
                best_source_tier=ind.best_source_tier or "C",
                independent_sources=ind.independent_sources,
                extraction_mode=ind.extraction_mode or "regex_verbatim",
                last_seen=ind.last_seen or now,
                type=ind.type,
                validators_passed=bool(ind.validators_passed),
            )
            new_score = self.scorer.score(ifs)
            ind.confidence = max(ind.confidence or 0, new_score)

            if ind.confidence >= 75 and ind.status != "published":
                ind.status = "published"
                stats["promoted"] += 1
                logger.info(
                    "Promoted to published: %s %s (score=%d, pulses=%d)",
                    ind.type, ind.value[:40], ind.confidence, pulse_count,
                )
