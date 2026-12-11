"""STIX 2.1 builder — maps Midnight Monkey objects to stix2 Python library objects.

Design:
- Deterministic IDs: uuid5(AIF_NAMESPACE, type+":"+value_norm+":"+str(framework_id))
- Every object carries provenance properties (spec §5.3)
- TLP:CLEAR marking applied to all public feed objects
- Revoked objects: revoked=True in STIX
"""

import uuid
import logging
from datetime import UTC, datetime, timedelta

import stix2

from midnight_monkey.models.db import Indicator

logger = logging.getLogger(__name__)

# Deterministic ID namespace for all Midnight Monkey STIX objects
AIF_NAMESPACE = uuid.UUID("6ba7b812-9dad-11d1-80b4-00c04fd430c8")  # DNS namespace, repurposed

# Public STIX identity for this feed — deterministic ID via uuid5
_MM_IDENTITY_ID = "identity--" + str(uuid.uuid5(AIF_NAMESPACE, "midnight-monkey:identity"))
AIF_IDENTITY = stix2.Identity(
    id=_MM_IDENTITY_ID,
    name="Midnight Monkey — Offensive AI Framework Radar",
    identity_class="system",
    description="Open source threat intelligence tracking agentic offensive AI frameworks and AI-attack tooling.",
    spec_version="2.1",
)

TLP_CLEAR = stix2.TLP_WHITE  # TLP:WHITE is the closest to TLP:CLEAR in stix2 library

# Type → STIX pattern template
_PATTERN_MAP = {
    "ipv4": "ipv4-addr:value = '{value}'",
    "ipv6": "ipv6-addr:value = '{value}'",
    "domain": "domain-name:value = '{value}'",
    "url": "url:value = '{value}'",
    "sha256": "file:hashes.'SHA-256' = '{value}'",
    "sha1": "file:hashes.'SHA-1' = '{value}'",
    "md5": "file:hashes.MD5 = '{value}'",
}

# STIX indicator type half-lives (days) for valid_until
_HALF_LIVES = {
    "ipv4": 30, "ipv6": 30, "domain": 90, "url": 60,
    "sha256": 365, "sha1": 365, "md5": 365, "package": 365,
    "fingerprint": 180, "default": 90,
}


def _det_id(stix_type: str, value_norm: str, framework_id: int | None) -> str:
    """Generate a deterministic STIX ID for dedup across runs."""
    seed = f"{stix_type}:{value_norm}:{framework_id}"
    det_uuid = uuid.uuid5(AIF_NAMESPACE, seed)
    return f"{stix_type}--{det_uuid}"


def _build_stix_pattern(ioc_type: str, value_norm: str) -> str | None:
    template = _PATTERN_MAP.get(ioc_type)
    if not template:
        return None
    escaped = value_norm.replace("'", "\\'")
    return f"[{template.format(value=escaped)}]"


def indicator_to_stix(ind: Indicator) -> stix2.Indicator | None:
    pattern = _build_stix_pattern(ind.type, ind.value_norm)
    if not pattern:
        logger.debug("No STIX pattern for type %s — skipping", ind.type)
        return None

    now = datetime.now(UTC)
    half_life = _HALF_LIVES.get(ind.type, _HALF_LIVES["default"])
    valid_until = (ind.last_seen or now) + timedelta(days=half_life)

    indicator_types = ["malicious-activity"]
    if ind.class_ == "fingerprint":
        indicator_types = ["anomalous-activity"]

    stix_id = _det_id("indicator", ind.value_norm, ind.framework_id)

    return stix2.Indicator(
        id=stix_id,
        name=f"{ind.type}:{ind.value_norm}",
        description=f"Extracted from AI adversary framework tracking. Type: {ind.type}, Class: {ind.class_}",
        pattern=pattern,
        pattern_type="stix",
        valid_from=ind.first_seen or now,
        valid_until=valid_until,
        indicator_types=indicator_types,
        confidence=ind.confidence or 0,
        created_by_ref=_MM_IDENTITY_ID,
        object_marking_refs=[TLP_CLEAR],
        revoked=(ind.status == "revoked"),
        custom_properties={
            "x_mm_class": ind.class_,
            "x_mm_extraction_mode": ind.extraction_mode or "",
            "x_mm_framework_id": ind.framework_id,
            "x_mm_grounded": ind.grounded,
        },
        spec_version="2.1",
        allow_custom=True,
    )


def build_bundle(indicators: list[Indicator]) -> stix2.Bundle:
    """Build a STIX 2.1 bundle from a list of Indicator ORM objects."""
    stix_objects: list = [AIF_IDENTITY]

    for ind in indicators:
        stix_ind = indicator_to_stix(ind)
        if stix_ind:
            stix_objects.append(stix_ind)

    return stix2.Bundle(objects=stix_objects, allow_custom=True)
