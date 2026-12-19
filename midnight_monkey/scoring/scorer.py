"""Confidence scoring engine — implements the formula from spec §5.2.

Scoring is intentionally weight-configurable via config/scoring.yaml.
All weights and thresholds live there; never hardcode them here.
"""

import math
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from functools import lru_cache

import yaml

from midnight_monkey.config import get_settings

logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def _load_config() -> dict:
    config_path = get_settings().config_dir / "scoring.yaml"
    with config_path.open() as f:
        return yaml.safe_load(f)


@dataclass
class IndicatorForScoring:
    grounded: bool
    best_source_tier: str         # A | B | C | D
    independent_sources: int      # 0, 1, 2, 3+
    extraction_mode: str          # regex_verbatim | llm_verbatim_2model | llm_verbatim_1model
    last_seen: datetime
    type: str                     # ipv4 | domain | url | sha256 | package | fingerprint | ...
    validators_passed: bool


class Scorer:
    def __init__(self):
        self._cfg = _load_config()

    def score(self, ind: IndicatorForScoring) -> int:
        """Return 0-100 confidence score. 0 if not grounded (hard gate)."""
        if not ind.grounded:
            return 0

        cfg = self._cfg
        weights = cfg["weights"]
        tiers = cfg["source_tiers"]
        corr_scores = cfg["corroboration_scores"]
        extract_scores = cfg["extraction_method_scores"]
        half_lives = cfg["half_life_days"]

        src = tiers.get(ind.best_source_tier, tiers["D"])
        corr_key = min(ind.independent_sources, 3)
        corr = corr_scores.get(corr_key, 1.0)
        extract = extract_scores.get(ind.extraction_mode, 0.3)
        half_life = half_lives.get(ind.type, half_lives["default"])
        rec = self._recency_decay(ind.last_seen, half_life)
        valid = 1.0 if ind.validators_passed else 0.0

        raw = (
            weights["source_tier"] * src
            + weights["corroboration"] * corr
            + weights["extraction_method"] * extract
            + weights["recency"] * rec
            + weights["validators"] * valid
        )
        return round(100 * raw)

    def _recency_decay(self, last_seen: datetime, half_life_days: int) -> float:
        """Exponential decay: 1.0 when fresh, → 0 as age approaches half-life."""
        now = datetime.now(UTC)
        age_days = max(0, (now - last_seen).total_seconds() / 86400)
        return math.exp(-0.693 * age_days / half_life_days)

    @property
    def auto_publish_threshold(self) -> int:
        return self._cfg["thresholds"]["auto_publish"]

    @property
    def review_queue_threshold(self) -> int:
        return self._cfg["thresholds"]["review_queue"]

    def route(self, score: int) -> str:
        """Return routing decision: 'publish' | 'review' | 'store'."""
        if score >= self.auto_publish_threshold:
            return "publish"
        if score >= self.review_queue_threshold:
            return "review"
        return "store"
