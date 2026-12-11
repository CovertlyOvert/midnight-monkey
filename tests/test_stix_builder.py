"""Tests for STIX 2.1 bundle building."""

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from midnight_monkey.stix_builder.builder import build_bundle, indicator_to_stix, _det_id


def _make_indicator(**kwargs) -> SimpleNamespace:
    """Create a minimal indicator-like object without an ORM session."""
    defaults = dict(
        id=1,
        class_="campaign",
        type="ipv4",
        value="203.0.113.42",
        value_norm="203.0.113.42",
        framework_id=1,
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        confidence=80,
        status="published",
        extraction_mode="regex_verbatim",
        grounded=True,
    )
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


def test_indicator_to_stix_ipv4():
    ind = _make_indicator()
    stix_obj = indicator_to_stix(ind)
    assert stix_obj is not None
    assert "[ipv4-addr:value = '203.0.113.42']" in stix_obj.pattern


def test_indicator_to_stix_sha256():
    h = "a" * 64
    ind = _make_indicator(type="sha256", value=h, value_norm=h)
    stix_obj = indicator_to_stix(ind)
    assert stix_obj is not None
    assert "SHA-256" in stix_obj.pattern


def test_indicator_to_stix_unknown_type():
    ind = _make_indicator(type="unknown_type", value="something", value_norm="something")
    stix_obj = indicator_to_stix(ind)
    assert stix_obj is None  # no pattern available


def test_build_bundle_includes_identity():
    ind = _make_indicator()
    bundle = build_bundle([ind])
    types = [obj.type for obj in bundle.objects]
    assert "identity" in types


def test_build_bundle_includes_indicator():
    ind = _make_indicator()
    bundle = build_bundle([ind])
    types = [obj.type for obj in bundle.objects]
    assert "indicator" in types


def test_deterministic_id_stable():
    id1 = _det_id("indicator", "203.0.113.42", 1)
    id2 = _det_id("indicator", "203.0.113.42", 1)
    assert id1 == id2


def test_deterministic_id_different_values():
    id1 = _det_id("indicator", "203.0.113.42", 1)
    id2 = _det_id("indicator", "203.0.113.43", 1)
    assert id1 != id2


def test_domain_stix_pattern():
    ind = _make_indicator(type="domain", value="evil.example.com", value_norm="evil.example.com")
    stix_obj = indicator_to_stix(ind)
    assert stix_obj is not None
    assert "domain-name:value" in stix_obj.pattern


def test_bundle_confidence_set():
    ind = _make_indicator(confidence=85)
    bundle = build_bundle([ind])
    for obj in bundle.objects:
        if obj.type == "indicator":
            assert obj.confidence == 85
