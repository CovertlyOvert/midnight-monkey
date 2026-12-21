"""Tests for the verbatim grounding check."""

from midnight_monkey.extraction.grounding import (
    ground_check,
    ground_quote,
    log_hallucination_reject,
)


def test_ground_check_present():
    assert ground_check("203.0.113.42", "The attacker used 203.0.113.42 to establish C2.")


def test_ground_check_missing():
    assert not ground_check("10.0.0.1", "The attacker used 203.0.113.42 to establish C2.")


def test_ground_check_case_insensitive():
    assert ground_check("EVIL.COM", "The domain evil.com was used.")


def test_ground_check_empty_value():
    assert not ground_check("", "Some text in the document.")


def test_ground_quote_valid():
    source = "The campaign used abliterated Llama variants for evasion."
    quote = "abliterated Llama variants for evasion"
    assert ground_quote(quote, source)


def test_ground_quote_too_short():
    assert not ground_quote("short", "The short text is here.")


def test_ground_quote_hallucinated():
    source = "The campaign used legitimate tools."
    quote = "The campaign used zero-day exploits against infrastructure"
    assert not ground_quote(quote, source)


def test_hallucination_reject_logs(caplog):
    import logging
    with caplog.at_level(logging.WARNING):
        log_hallucination_reject("ttp", "T9999", "https://example.com/report")
    assert "hallucination_reject" in caplog.text
    assert "T9999" in caplog.text
