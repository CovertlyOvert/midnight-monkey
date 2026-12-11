"""Verbatim grounding check for LLM-extracted values.

The LLM never originates indicator values — it only classifies and contextualizes
things that deterministic code already found in the source text. This module
enforces that contract: any value returned by the LLM must exist verbatim in
the source document, normalized identically to how we normalize it.

A failed grounding check results in a hallucination_reject log entry.
"""

import logging
import unicodedata

logger = logging.getLogger(__name__)


def _normalize_for_grounding(text: str) -> str:
    """Lowercase, strip accents, collapse whitespace, remove common punctuation wrappers."""
    text = text.lower().strip()
    text = unicodedata.normalize("NFKD", text)
    text = text.encode("ascii", errors="ignore").decode("ascii")
    # Collapse multiple whitespace
    import re
    text = re.sub(r"\s+", " ", text)
    return text


def ground_check(value: str, source_text: str) -> bool:
    """Return True if the normalized value appears anywhere in the normalized source."""
    norm_value = _normalize_for_grounding(value)
    norm_source = _normalize_for_grounding(source_text)
    if not norm_value:
        return False
    return norm_value in norm_source


def ground_quote(quote: str, source_text: str) -> bool:
    """Check that an evidence_quote is a substring of the source (spec §5.1 rule 3)."""
    if not quote or len(quote) < 10:
        return False
    return ground_check(quote, source_text)


def log_hallucination_reject(item_type: str, value: str, source_url: str) -> None:
    logger.warning(
        "hallucination_reject type=%s value=%r source=%s",
        item_type,
        value[:80],
        source_url,
    )
