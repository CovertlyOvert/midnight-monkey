"""Gold set evaluation harness.

Runs the deterministic extraction pipeline against labeled fixtures and
measures precision, recall, and validator behavior.

Add more fixtures under tests/gold_set/fixtures/ following the README schema.
"""

import json
import logging
from pathlib import Path

import pytest

from midnight_monkey.extraction.deterministic import extract_indicators

FIXTURES_DIR = Path(__file__).parent / "fixtures"
logger = logging.getLogger(__name__)


def _load_fixture(label_file: Path) -> dict:
    with label_file.open() as f:
        return json.load(f)


def _load_report(label_file: Path) -> str:
    report_file = label_file.parent / "report.txt"
    if report_file.exists():
        return report_file.read_text()
    # Fallback: single fixtures dir
    report_file = FIXTURES_DIR / "sample_report.txt"
    return report_file.read_text()


def _run_extraction(text: str) -> dict:
    """Run deterministic extraction and return categorized results."""
    indicators = extract_indicators(text)
    return {
        "extracted": indicators,
        "passed": [i for i in indicators if i.validators_passed],
        "failed_validation": [i for i in indicators if not i.validators_passed],
        "by_type": {t: [i for i in indicators if i.type == t] for t in set(i.type for i in indicators)},
    }


class TestGoldSetExtraction:
    """Deterministic extraction tests against gold set fixtures."""

    @pytest.fixture(autouse=True)
    def setup(self):
        label_file = FIXTURES_DIR / "labels.json"
        self.labels = _load_fixture(label_file)
        self.report_text = _load_report(label_file)
        self.extraction = _run_extraction(self.report_text)

    def test_true_positive_ips_extracted(self):
        """IPs labeled should_extract=True must appear in extracted+validated results."""
        expected_ips = {
            ind["value"] for ind in self.labels["indicators"]
            if ind["type"] == "ipv4" and ind["should_extract"]
        }
        extracted_ips = {
            i.value_norm for i in self.extraction["passed"]
            if i.type == "ipv4"
        }
        for ip in expected_ips:
            assert ip in extracted_ips, f"Expected IP {ip} not found in extraction"

    def test_private_ip_rejected(self):
        """RFC1918 IPs must NOT appear in validated indicators."""
        rejected = {
            ind["value"] for ind in self.labels["indicators"]
            if ind["type"] == "ipv4" and not ind["should_extract"]
        }
        passed_ips = {i.value_norm for i in self.extraction["passed"] if i.type == "ipv4"}
        for ip in rejected:
            assert ip not in passed_ips, f"Private IP {ip} should have been rejected by validators"

    def test_benign_domain_rejected(self):
        """Known-benign domains must NOT appear in validated indicators."""
        rejected = {
            ind["value"] for ind in self.labels["indicators"]
            if ind["type"] == "domain" and not ind["should_extract"]
        }
        passed_domains = {i.value_norm for i in self.extraction["passed"] if i.type == "domain"}
        for domain in rejected:
            assert domain not in passed_domains, f"Benign domain {domain} should have been rejected"

    def test_sha256_extracted(self):
        """SHA-256 hashes must be extracted and validated."""
        expected_hashes = {
            ind["value"] for ind in self.labels["indicators"]
            if ind["type"] == "sha256" and ind["should_extract"]
        }
        extracted_hashes = {i.value_norm for i in self.extraction["passed"] if i.type == "sha256"}
        for h in expected_hashes:
            assert h in extracted_hashes, f"Hash {h[:16]}... not found"

    def test_all_indicators_grounded(self):
        """Every extracted indicator must be grounded in the source text."""
        for ind in self.extraction["extracted"]:
            assert ind.grounded, f"Ungrounded indicator found: {ind.type}:{ind.value}"

    def test_extraction_precision(self):
        """Precision: extracted & valid indicators should have no false positives from should_extract=False set."""
        false_positive_values = {
            ind["value"].lower() for ind in self.labels["indicators"]
            if not ind["should_extract"]
        }
        passed_values = {i.value_norm.lower() for i in self.extraction["passed"]}
        fps = passed_values & false_positive_values
        assert not fps, f"False positives in extraction: {fps}"

    def test_summary(self, capfd):
        """Print extraction summary (always passes; for visibility)."""
        total_labeled = sum(1 for i in self.labels["indicators"] if i["should_extract"])
        total_extracted = len(self.extraction["passed"])
        print(f"\n--- Gold Set Summary ---")
        print(f"Labeled as extract: {total_labeled}")
        print(f"Extracted & valid:  {total_extracted}")
        print(f"Types found: {list(self.extraction['by_type'].keys())}")
        assert True  # always passes
