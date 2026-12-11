"""Base collector class and shared utilities."""

import hashlib
import logging
from abc import ABC, abstractmethod
from datetime import UTC, datetime

logger = logging.getLogger(__name__)


def content_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def now_utc() -> datetime:
    return datetime.now(UTC)


class BaseCollector(ABC):
    """All collectors inherit from this. Each produces RawDocument dicts."""

    name: str = "base"

    @abstractmethod
    async def collect(self) -> list[dict]:
        """Return list of raw document dicts ready to upsert into raw_documents."""
        ...

    def _make_doc(
        self,
        source_id: int | None,
        url: str,
        text_body: str,
        published_at: datetime | None = None,
        meta: dict | None = None,
    ) -> dict:
        return {
            "source_id": source_id,
            "url": url,
            "canonical_url": url,
            "content_sha256": content_sha256(text_body),
            "fetched_at": now_utc(),
            "published_at": published_at,
            "text_body": text_body,
            "meta": meta or {},
        }
