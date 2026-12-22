"""Deterministic GitHub repo-link extraction from collected documents.

Documents are hostile input. This module never fetches anything: it only
pattern-matches text, so a malicious page can at worst add a *pending*
candidate that a human has to approve.
"""

import re
from dataclasses import dataclass

# Paths under github.com that are not user/org namespaces.
_RESERVED_OWNERS = frozenset({
    "about", "advisories", "apps", "collections", "contact", "customer-stories",
    "enterprise", "events", "explore", "features", "issues", "login", "marketplace",
    "notifications", "orgs", "pricing", "pulls", "readme", "resources", "search",
    "security", "settings", "sponsors", "site", "solutions", "topics", "trending",
    "users", "join", "new", "codespaces", "copilot", "team",
})

_REPO_RE = re.compile(
    r"https?://(?:www\.)?github\.com/"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"([A-Za-z0-9._-]{1,100})",
    re.IGNORECASE,
)

# Analysts often defang URLs in reports: hxxps://github[.]com/owner/repo
_REFANG = (
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[:\]|\(:\)"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"\[://\]"), "://"),
)

_AI_RE = re.compile(
    r"\b(ai|llm|llms|gpt|claude|agent|agents|agentic|autonomous|copilot|mcp|"
    r"language model|machine learning|generative)\b",
    re.IGNORECASE,
)
_OFFENSE_RE = re.compile(
    r"\b(pentest\w*|penetration|exploit\w*|red[ -]?team\w*|offensive|attack\w*|"
    r"recon\w*|post-exploitation|vulnerabilit\w+|malware|intrusion|threat actor\w*|"
    r"campaign|c2|command[- ]and[- ]control|jailbreak\w*|prompt injection)\b",
    re.IGNORECASE,
)

CONTEXT_WINDOW = 300


@dataclass(frozen=True)
class RepoRef:
    owner: str
    repo: str
    context: str

    @property
    def key(self) -> str:
        return f"{self.owner}/{self.repo}".lower()

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def repo_key(url: str | None) -> str | None:
    """Normalise a GitHub URL (or owner/repo) to a lowercase 'owner/repo' key."""
    if not url:
        return None
    m = _REPO_RE.search(refang(url))
    if m:
        repo = _clean_repo(m.group(2))
        return f"{m.group(1)}/{repo}".lower() if repo else None
    plain = re.fullmatch(r"([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})", url.strip())
    if plain:
        repo = _clean_repo(plain.group(2))
        return f"{plain.group(1)}/{repo}".lower() if repo else None
    return None


def _clean_repo(repo: str) -> str | None:
    repo = repo.rstrip(".-_")
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    repo = repo.rstrip(".-_")
    if not repo or set(repo) <= {"."}:
        return None
    return repo


def has_offensive_ai_context(context: str) -> bool:
    """True if the text around a link mentions both AI and offensive security."""
    return bool(_AI_RE.search(context) and _OFFENSE_RE.search(context))


def extract_repo_links(text: str, *, gate: bool = True) -> list[RepoRef]:
    """Return unique GitHub repo references found in `text`.

    With gate=True (default) a link only counts when the surrounding text
    mentions both AI and offensive security, which keeps unrelated links
    (CVE PoCs, vendor tooling, MITRE) out of the review queue.
    """
    if not text:
        return []
    text = refang(text)
    seen: dict[str, RepoRef] = {}
    for m in _REPO_RE.finditer(text):
        owner, raw_repo = m.group(1), m.group(2)
        if owner.lower() in _RESERVED_OWNERS:
            continue
        repo = _clean_repo(raw_repo)
        if not repo:
            continue
        start = max(0, m.start() - CONTEXT_WINDOW)
        end = min(len(text), m.end() + CONTEXT_WINDOW)
        context = " ".join(text[start:end].split())
        ref = RepoRef(owner=owner, repo=repo, context=context)
        if ref.key in seen:
            continue
        if gate and not has_offensive_ai_context(context):
            continue
        seen[ref.key] = ref
    return list(seen.values())
