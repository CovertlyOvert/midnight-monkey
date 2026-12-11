"""RSS collector for Tier A/B threat intel blogs and advisories."""

import logging
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import feedparser
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from midnight_monkey.collectors.base import BaseCollector, now_utc

logger = logging.getLogger(__name__)


class RSSCollector(BaseCollector):
    name = "rss"

    def __init__(self, sources: list[dict]):
        """sources: list of dicts with keys: id, name, url, tier, keyword_filter (optional)."""
        self.sources = [s for s in sources if s.get("kind") == "rss" and s.get("enabled", True)]
        self._client = httpx.AsyncClient(timeout=30, follow_redirects=True, headers={
            "User-Agent": "midnight-monkey/0.1 (open source threat intel; https://github.com/CovertlyOvert/midnight-monkey)",
        })

    async def collect(self) -> list[dict]:
        docs = []
        for source in self.sources:
            try:
                new_docs = await self._collect_source(source)
                docs.extend(new_docs)
                logger.info("RSS %s: fetched %d documents", source["name"], len(new_docs))
            except Exception as exc:
                logger.warning("RSS collect failed for %s: %s", source.get("url"), exc)
        return docs

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=4, max=30))
    async def _collect_source(self, source: dict) -> list[dict]:
        resp = await self._client.get(source["url"])
        resp.raise_for_status()
        feed = feedparser.parse(resp.text)

        keyword_filter = source.get("keyword_filter")  # list[str] or None

        docs = []
        skipped = 0
        for entry in feed.entries:
            url = entry.get("link", "")
            if not url:
                continue

            title = entry.get("title", "")
            summary = entry.get("summary", "")
            content = ""
            for c in entry.get("content", []):
                if c.get("type") in ("text/plain", "text/html"):
                    content += c.get("value", "")

            summary_clean = re.sub(r"<[^>]+>", " ", summary)
            content_clean = re.sub(r"<[^>]+>", " ", content)

            # Keyword gate: entry must mention at least one keyword in title or body
            if keyword_filter:
                haystack = f"{title} {summary_clean} {content_clean}".lower()
                if not any(kw.lower() in haystack for kw in keyword_filter):
                    skipped += 1
                    continue

            text = f"Title: {title}\nURL: {url}\n\n{summary_clean}\n\n{content_clean}".strip()
            if not text:
                continue

            published_at = _parse_feed_date(entry)

            docs.append(self._make_doc(
                source_id=source.get("id"),
                url=url,
                text_body=text,
                published_at=published_at,
                meta={
                    "kind": "rss_entry",
                    "source_name": source["name"],
                    "source_tier": source.get("tier", "C"),
                    "title": title,
                    "tags": [t.get("term", "") for t in entry.get("tags", [])],
                },
            ))

        if skipped:
            logger.debug("RSS %s: skipped %d entries (keyword filter)", source["name"], skipped)
        return docs

    async def aclose(self):
        await self._client.aclose()


def _parse_feed_date(entry) -> datetime | None:  # noqa: ANN001
    for attr in ("published_parsed", "updated_parsed"):
        t = entry.get(attr)
        if t:
            try:
                from time import mktime
                return datetime.fromtimestamp(mktime(t), tz=UTC)
            except Exception:
                pass
    for attr in ("published", "updated"):
        s = entry.get(attr, "")
        if s:
            try:
                return parsedate_to_datetime(s)
            except Exception:
                pass
    return None
