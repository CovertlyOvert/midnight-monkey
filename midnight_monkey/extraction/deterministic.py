"""Deterministic IOC extraction using regex and ioc-finder.

Rules:
- Defang/refang input before extraction
- Use ioc-finder + custom patterns
- Run validators before returning results
- Never infer; only return values present verbatim in the source text
"""

import hashlib
import ipaddress
import re
import logging
from dataclasses import dataclass, field
from urllib.parse import urlparse

try:
    from ioc_finder import find_iocs
    IOC_FINDER_AVAILABLE = True
except ImportError:
    IOC_FINDER_AVAILABLE = False
    logging.getLogger(__name__).warning("ioc-finder not available; using regex-only extraction")

logger = logging.getLogger(__name__)

# --- Defang patterns ----------------------------------------------------------

DEFANG_PATTERNS = [
    (re.compile(r"hxxps?", re.IGNORECASE), lambda m: m.group(0).replace("x", "t").replace("X", "T")),
    (re.compile(r"\[dot\]", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[\.\]"), "."),
    (re.compile(r"\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[at\]", re.IGNORECASE), "@"),
    (re.compile(r"\(at\)", re.IGNORECASE), "@"),
]

# Custom patterns for things ioc-finder may miss
_RE_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_RE_SHA1 = re.compile(r"\b[0-9a-fA-F]{40}\b")
_RE_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_RE_DOCKER = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:/[a-z0-9_\-\.]+)+(?::[a-z0-9_\-\.]+)?@?[a-z0-9:]*\b"
)
_RE_PYPI = re.compile(r"\bpip install\s+([a-zA-Z0-9_\-]+(?:\[[\w,\s]+\])?(?:==[\d\.]+)?)\b")
_RE_NPM = re.compile(r"\bnpm install\s+([a-zA-Z0-9_\-@/]+(?:@[\d\.]+)?)\b")

# Known-benign domains/IPs that should not be treated as IOCs
BENIGN_DOMAINS = {
    "github.com", "githubusercontent.com", "pypi.org", "npmjs.com",
    "docs.python.org", "python.org", "example.com", "example.org",
    "localhost", "mitre.org", "attack.mitre.org", "atlas.mitre.org",
    "cisa.gov", "nist.gov", "nvd.nist.gov",
    # Go / Rust / .NET package hosts
    "golang.org", "google.golang.org", "pkg.go.dev",
    "crates.io", "docs.rs",
    "nuget.org", "rubygems.org",
    # CI / badge / docs hosting
    "shields.io", "badge.fury.io", "codecov.io", "coveralls.io",
    "readthedocs.io", "readthedocs.org",
    # LLM API providers — used as backends by virtually every agentic framework;
    # presence in a document is not a fingerprint of any specific tool
    "openai.com", "api.openai.com", "platform.openai.com",
    "anthropic.com", "api.anthropic.com",
    "mistral.ai", "api.mistral.ai",
    "x.ai", "api.x.ai",
    "openrouter.ai", "openrouter.ai",
    "together.ai", "api.together.xyz",
    "groq.com", "api.groq.com",
    "deepseek.com", "api.deepseek.com",
    "moonshot.ai", "platform.moonshot.ai",
    "minimax.io",
    "cohere.com", "api.cohere.com",
    "ai.google.dev", "generativelanguage.googleapis.com",
    "perplexity.ai",
    "deepinfra.com",
    "replicate.com",
    # Model hosting platforms — widely abused as payload stores but too broad to
    # track as a domain IOC; track the specific artefact (sha256/url) instead
    "huggingface.co", "huggingface.co",
    # Common AI-adjacent SaaS that appear in framework docs
    "discord.com", "discord.gg",
    "slack.com",
    "tavily.com", "firecrawl.dev", "serper.dev", "serapi.com",
}

# Source-code file extensions that ioc-finder may misparse as domain names
_CODE_FILE_EXTENSIONS = frozenset({
    ".md", ".go", ".py", ".rs", ".js", ".ts", ".tsx", ".jsx",
    ".html", ".htm", ".txt", ".yaml", ".yml", ".json", ".toml",
    ".lock", ".sh", ".bat", ".ps1", ".rb", ".java", ".cpp", ".c", ".h",
})

# Go module hosting roots — paths like golang.org/x/crypto are imports, not container images
_GO_REGISTRY_HOSTS = frozenset({
    "golang.org", "google.golang.org", "pkg.go.dev",
    "k8s.io", "sigs.k8s.io", "gopkg.in", "go.uber.org",
})

# RFC1918 and reserved ranges
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
]


@dataclass
class ExtractedIndicator:
    type: str           # ipv4|ipv6|domain|url|sha256|sha1|md5|cve|package|docker
    value: str          # original form
    value_norm: str     # normalized form used for dedup/grounding
    class_: str = "fingerprint"  # fingerprint|campaign
    extraction_mode: str = "regex_verbatim"
    grounded: bool = True
    validators_passed: bool = True
    validator_notes: list[str] = field(default_factory=list)


def refang(text: str) -> str:
    """Reverse common defanging patterns."""
    result = text
    for pattern, replacement in DEFANG_PATTERNS:
        if callable(replacement):
            result = pattern.sub(replacement, result)
        else:
            result = pattern.sub(replacement, result)
    return result


def normalize_value(ioc_type: str, value: str) -> str:
    """Normalize a value for deduplication and grounding checks."""
    v = value.strip().lower()
    if ioc_type in ("url",):
        # Normalize scheme and lowercase
        return v.rstrip("/")
    if ioc_type in ("domain",):
        return v.rstrip(".")
    if ioc_type in ("sha256", "sha1", "md5"):
        return v.lower()
    if ioc_type == "cve":
        return value.strip().upper()  # CVE IDs are uppercase by convention
    if ioc_type in ("ipv4", "ipv6"):
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return v
    return v


def is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def is_benign_domain(domain: str) -> bool:
    domain_lower = domain.lower().rstrip(".")
    if domain_lower in BENIGN_DOMAINS:
        return True
    for benign in BENIGN_DOMAINS:
        if domain_lower.endswith("." + benign):
            return True
    return False


def validate_indicator(ind: ExtractedIndicator) -> ExtractedIndicator:
    """Run validators; set validators_passed=False and add notes on failure."""
    notes = []

    if ind.type == "ipv4":
        if is_private_ip(ind.value_norm):
            notes.append("RFC1918/reserved IP — not an IOC")
            ind.validators_passed = False

    elif ind.type == "domain":
        # Reject values whose last component is a code file extension (e.g. eula.md, worker.go)
        _, _, last = ind.value_norm.rpartition(".")
        if f".{last}" in _CODE_FILE_EXTENSIONS:
            notes.append(f"File path extension .{last} — not a domain")
            ind.validators_passed = False
        if is_benign_domain(ind.value_norm):
            notes.append("Known-benign domain")
            ind.validators_passed = False
        if len(ind.value_norm) < 4 or "." not in ind.value_norm:
            notes.append("Malformed domain")
            ind.validators_passed = False

    elif ind.type == "sha256":
        if len(ind.value_norm) != 64 or not all(c in "0123456789abcdef" for c in ind.value_norm):
            notes.append("Malformed SHA-256")
            ind.validators_passed = False

    elif ind.type == "md5":
        if len(ind.value_norm) != 32 or not all(c in "0123456789abcdef" for c in ind.value_norm):
            notes.append("Malformed MD5")
            ind.validators_passed = False

    elif ind.type == "url":
        try:
            parsed = urlparse(ind.value_norm)
            if not parsed.scheme or not parsed.netloc:
                notes.append("Malformed URL")
                ind.validators_passed = False
            elif is_benign_domain(parsed.netloc.split(":")[0]):
                notes.append("URL on known-benign domain")
                ind.validators_passed = False
        except Exception:
            notes.append("URL parse error")
            ind.validators_passed = False

    ind.validator_notes = notes
    return ind


def ground_check(value_norm: str, source_text_norm: str) -> bool:
    """Verbatim grounding: normalized value must appear in normalized source text."""
    return value_norm in source_text_norm


def extract_indicators(text: str, source_id: int | None = None) -> list[ExtractedIndicator]:
    """Extract all indicators from text. Returns only grounded, validated results."""
    refanged = refang(text)
    source_norm = refanged.lower()

    results: list[ExtractedIndicator] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, value: str, class_: str = "campaign") -> None:
        norm = normalize_value(ioc_type, value)
        key = (ioc_type, norm)
        if key in seen:
            return
        seen.add(key)

        # For prefixed packages (pypi:xxx, npm:xxx), also check the bare name
        bare = norm.split(":", 1)[-1] if ":" in norm else norm
        grounded = (ground_check(norm, source_norm)
                    or ground_check(value.lower(), source_norm)
                    or ground_check(bare, source_norm))
        if not grounded:
            logger.debug("Grounding failed for %s:%s — dropping", ioc_type, value)
            return

        ind = ExtractedIndicator(
            type=ioc_type,
            value=value,
            value_norm=norm,
            class_=class_,
            extraction_mode="regex_verbatim",
            grounded=True,
        )
        ind = validate_indicator(ind)
        results.append(ind)

    # 1. ioc-finder (most comprehensive)
    if IOC_FINDER_AVAILABLE:
        try:
            iocs = find_iocs(refanged)
            for ip in iocs.get("ipv4s", []):
                _add("ipv4", ip)
            for ip in iocs.get("ipv6s", []):
                _add("ipv6", ip)
            for domain in iocs.get("domains", []):
                _add("domain", domain, class_="fingerprint")
            for url in iocs.get("urls", []):
                _add("url", url)
            for h in iocs.get("sha256s", []):
                _add("sha256", h, class_="fingerprint")
            for h in iocs.get("sha1s", []):
                _add("sha1", h, class_="fingerprint")
            for h in iocs.get("md5s", []):
                _add("md5", h, class_="fingerprint")
        except Exception as e:
            logger.warning("ioc-finder error: %s", e)

    # 2. Custom regex patterns
    for m in _RE_SHA256.finditer(refanged):
        _add("sha256", m.group(0), class_="fingerprint")
    for m in _RE_SHA1.finditer(refanged):
        _add("sha1", m.group(0), class_="fingerprint")
    for m in _RE_MD5.finditer(refanged):
        # MD5 is 32 hex chars; skip if it looks like part of a SHA256/SHA1
        v = m.group(0)
        if ("sha256:" + v) not in source_norm and ("sha1:" + v) not in source_norm:
            _add("md5", v, class_="fingerprint")
    for m in _RE_CVE.finditer(refanged):
        _add("cve", m.group(0).upper(), class_="fingerprint")
    for m in _RE_PYPI.finditer(refanged):
        pkg = m.group(1).split("[")[0].split("==")[0].strip()
        _add("package", f"pypi:{pkg}", class_="fingerprint")
    for m in _RE_NPM.finditer(refanged):
        pkg = m.group(1).strip()
        _add("package", f"npm:{pkg}", class_="fingerprint")

    for m in _RE_DOCKER.finditer(refanged):
        img = m.group(0)
        registry = img.split("/")[0]
        # Skip Go module import paths (no tag colon and rooted at a known Go host)
        if registry.lower() in _GO_REGISTRY_HOSTS and ":" not in img:
            logger.debug("Skipping Go import path: %s", img)
            continue
        # Skip truly benign registries (docker hub official images are noise here)
        if not is_benign_domain(registry) and registry not in {"docker.io", "registry-1.docker.io"}:
            _add("docker", img, class_="fingerprint")

    return results
