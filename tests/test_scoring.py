"""Tests for the confidence scoring engine."""

from datetime import UTC, datetime, timedelta

import pytest

from midnight_monkey.scoring.scorer import IndicatorForScoring, Scorer


@pytest.fixture
def scorer():
    return Scorer()


def _ind(**kwargs) -> IndicatorForScoring:
    defaults = dict(
        grounded=True,
        best_source_tier="A",
        independent_sources=1,
        extraction_mode="regex_verbatim",
        last_seen=datetime.now(UTC),
        type="ipv4",
        validators_passed=True,
    )
    defaults.update(kwargs)
    return IndicatorForScoring(**defaults)


def test_ungrounded_always_zero(scorer):
    ind = _ind(grounded=False)
    assert scorer.score(ind) == 0


def test_tier_a_scores_higher_than_tier_d(scorer):
    score_a = scorer.score(_ind(best_source_tier="A"))
    score_d = scorer.score(_ind(best_source_tier="D"))
    assert score_a > score_d


def test_regex_scores_higher_than_llm_single(scorer):
    score_regex = scorer.score(_ind(extraction_mode="regex_verbatim"))
    score_llm = scorer.score(_ind(extraction_mode="llm_verbatim_1model"))
    assert score_regex > score_llm


def test_corroboration_increases_score(scorer):
    score_0 = scorer.score(_ind(independent_sources=0))
    score_2 = scorer.score(_ind(independent_sources=2))
    assert score_2 > score_0


def test_validators_failed_decreases_score(scorer):
    score_pass = scorer.score(_ind(validators_passed=True))
    score_fail = scorer.score(_ind(validators_passed=False))
    assert score_pass > score_fail


def test_stale_indicator_scores_lower(scorer):
    fresh = scorer.score(_ind(last_seen=datetime.now(UTC), type="ipv4"))
    stale = scorer.score(_ind(last_seen=datetime.now(UTC) - timedelta(days=90), type="ipv4"))
    assert fresh > stale


def test_routing_thresholds(scorer):
    # High confidence → publish
    high_score = scorer.score(_ind(
        best_source_tier="A",
        independent_sources=2,
        extraction_mode="regex_verbatim",
        last_seen=datetime.now(UTC),
        validators_passed=True,
    ))
    assert scorer.route(high_score) in ("publish", "review")  # depends on exact score

    assert scorer.route(80) == "publish"
    assert scorer.route(60) == "review"
    assert scorer.route(30) == "store"


def test_score_range(scorer):
    for tier in ("A", "B", "C", "D"):
        s = scorer.score(_ind(best_source_tier=tier))
        assert 0 <= s <= 100, f"Score out of range for tier {tier}: {s}"
