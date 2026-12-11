"""Tests for deterministic IOC extraction."""

import pytest
from midnight_monkey.extraction.deterministic import (
    extract_indicators,
    is_private_ip,
    is_benign_domain,
    normalize_value,
    refang,
)


def test_refang_hxxp():
    assert refang("hxxps://malicious.example.com/path") == "https://malicious.example.com/path"


def test_refang_dot_notation():
    assert refang("192[.]168[.]1[.]1") == "192.168.1.1"
    assert refang("evil[dot]com") == "evil.com"
    assert refang("user[at]evil.com") == "user@evil.com"


def test_extract_ipv4():
    text = "The attacker used IP 203.0.113.42 to connect."
    indicators = extract_indicators(text)
    types = [i.type for i in indicators if i.validators_passed]
    assert "ipv4" in types
    vals = [i.value_norm for i in indicators if i.type == "ipv4" and i.validators_passed]
    assert "203.0.113.42" in vals


def test_private_ip_filtered():
    text = "Internal server 192.168.1.1 was not externally accessible."
    indicators = extract_indicators(text)
    for ind in indicators:
        if ind.type == "ipv4":
            assert not ind.validators_passed or ind.value_norm != "192.168.1.1"


def test_extract_sha256():
    sha = "a" * 64
    text = f"File hash: {sha}"
    indicators = extract_indicators(text)
    hashes = [i.value_norm for i in indicators if i.type == "sha256"]
    assert sha in hashes


def test_extract_domain():
    text = "The campaign C2 pointed to attacker-panel.xyz for command dispatch."
    indicators = extract_indicators(text)
    domains = [i.value_norm for i in indicators if i.type == "domain"]
    assert any("attacker-panel.xyz" in d for d in domains)


def test_benign_domain_filtered():
    text = "Download from https://github.com/user/repo or https://pypi.org/project/foo"
    indicators = extract_indicators(text)
    for ind in indicators:
        if ind.type in ("domain", "url"):
            assert ind.validators_passed is False or "github.com" not in ind.value_norm


def test_grounding_enforced():
    text = "Only this domain exists: c2.badactor.net"
    indicators = extract_indicators(text)
    for ind in indicators:
        assert ind.grounded, f"Indicator {ind.value} should be grounded in source"


def test_cve_extraction():
    text = "Exploiting CVE-2024-12345 in the target environment."
    indicators = extract_indicators(text)
    cves = [i.value_norm for i in indicators if i.type == "cve"]
    assert "CVE-2024-12345" in cves


def test_pypi_package_extraction():
    text = "The agent runs: pip install pentagi[tools]==1.2.3"
    indicators = extract_indicators(text)
    pkgs = [i.value_norm for i in indicators if i.type == "package"]
    assert any("pypi:pentagi" in p for p in pkgs)


def test_defanged_url_extracted():
    text = "Callback URL: hxxps://c2[.]badactor[.]net/cmd/exec"
    indicators = extract_indicators(text)
    urls = [i.value for i in indicators if i.type == "url"]
    assert any("https://c2.badactor.net" in u for u in urls)


def test_normalize_domain():
    assert normalize_value("domain", "EVIL.COM.") == "evil.com"


def test_normalize_sha256():
    h = "A" * 64
    assert normalize_value("sha256", h) == h.lower()


def test_is_private_ip():
    assert is_private_ip("10.0.0.1")
    assert is_private_ip("192.168.100.1")
    assert is_private_ip("172.16.0.1")
    assert not is_private_ip("8.8.8.8")
    assert not is_private_ip("203.0.113.1")


def test_is_benign_domain():
    assert is_benign_domain("github.com")
    assert is_benign_domain("api.github.com")
    assert not is_benign_domain("evil-c2.example.xyz")
