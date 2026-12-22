"""Framework discovery service: candidate upserts, review actions, coverage vs a gold set.

Nothing here auto-promotes a candidate. Approval is always a human action, and the
approved framework becomes `active`, so it is collected and published. A watch tier
that collects without publishing needs status filters on the feeds and public
routes first (see ROADMAP.md, slice 2).
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.discovery.repo_links import RepoRef, extract_repo_links, repo_key
from midnight_monkey.models.db import CandidateFramework, Framework, RawDocument

TIER_RANK = {"A": 4, "B": 3, "C": 2, "D": 1}
FAMILIES = ("agentic_offense", "ai_system_attack")
GITHUB_KINDS = {"github_repo", "github_release", "github_readme", "github_issue", "github_advisory"}


def norm(name: str) -> str:
    """Lowercase and strip everything but letters and digits: 'Hermes Agent' == 'hermes-agent'."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def names_match(a: str, b: str) -> bool:
    """Equal after normalisation, or one contains the other and covers >=60% of it (min 6 chars)."""
    na, nb = norm(a), norm(b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    short, long_ = sorted((na, nb), key=len)
    return len(short) >= 6 and short in long_ and len(short) / len(long_) >= 0.6


def slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def better_tier(current: str | None, new: str | None) -> str | None:
    if not new:
        return current
    if not current:
        return new
    return new if TIER_RANK.get(new, 0) > TIER_RANK.get(current, 0) else current


def doc_tier(meta: dict | None) -> str:
    """Source tier of a stored document, mirroring the collector pipeline rules."""
    meta = meta or {}
    if meta.get("kind") in GITHUB_KINDS:
        return "A"
    return str(meta.get("source_tier", "C"))


@dataclass
class TrackedIndex:
    repo_keys: set[str]
    name_norms: set[str]


async def tracked_index(db: AsyncSession) -> TrackedIndex:
    keys: set[str] = set()
    names: set[str] = set()
    for fw in (await db.execute(select(Framework))).scalars().all():
        for url in [fw.upstream_repo, *(fw.associated_repos or [])]:
            key = repo_key(str(url)) if url else None
            if key:
                keys.add(key)
        for n in [fw.name, fw.slug, *(fw.aliases or [])]:
            if norm(str(n)):
                names.add(norm(str(n)))
    return TrackedIndex(keys, names)


async def _all_candidates(db: AsyncSession) -> list[CandidateFramework]:
    return list((await db.execute(select(CandidateFramework))).scalars().all())


def _find_by_repo(cands: list[CandidateFramework], key: str) -> CandidateFramework | None:
    for c in cands:
        if c.repo_url and repo_key(c.repo_url) == key:
            return c
    return None


def _find_by_name(cands: list[CandidateFramework], name: str) -> CandidateFramework | None:
    """Prefer an exact (case-insensitive) name match, then a normalised match."""
    for c in cands:
        if c.name.lower() == name.lower():
            return c
    for c in cands:
        if names_match(c.name, name):
            return c
    return None


async def upsert_candidate(
    db: AsyncSession,
    *,
    name: str,
    context: str | None,
    source_url: str | None,
    document_id: int | None,
    tier: str | None,
    repo_url: str | None = None,
    via: str = "llm_mention",
    tracked: TrackedIndex | None = None,
) -> str:
    """Create or update a candidate. Returns 'tracked', 'new' or 'updated'."""
    tracked = tracked or await tracked_index(db)
    key = repo_key(repo_url)
    if key and key in tracked.repo_keys:
        return "tracked"
    if norm(name) in tracked.name_norms:
        return "tracked"

    cands = await _all_candidates(db)
    existing = _find_by_repo(cands, key) if key else None
    if existing is None:
        by_name = _find_by_name(cands, name)
        # Never merge two different repos that merely share a name (forks, impostors).
        if by_name is not None and not (by_name.repo_url and key and repo_key(by_name.repo_url) != key):
            existing = by_name

    now = datetime.now(UTC)
    if existing:
        existing.mention_count += 1
        existing.last_seen = now
        existing.best_source_tier = better_tier(existing.best_source_tier, tier)
        if repo_url and not existing.repo_url:
            existing.repo_url = repo_url
        if context and not existing.context:
            existing.context = context
        return "updated"

    taken = {c.name.lower() for c in cands}
    final_name = name
    if name.lower() in taken and repo_url:
        final_name = key or name  # 'owner/repo' keeps the unique-name index happy
    db.add(CandidateFramework(
        name=final_name,
        context=context,
        source_url=source_url,
        source_document_id=document_id,
        mention_count=1,
        first_seen=now,
        last_seen=now,
        status="pending",
        repo_url=repo_url,
        best_source_tier=tier,
        discovered_via=via,
    ))
    await db.flush()
    return "new"


async def discover_from_text(
    db: AsyncSession,
    *,
    text: str,
    source_url: str | None,
    tier: str | None,
    document_id: int | None,
) -> tuple[list[RepoRef], int]:
    """Extract gated repo links from a document and record them as candidates.

    Returns (all gated refs, number of brand-new candidates).
    """
    refs = extract_repo_links(text)
    if not refs:
        return [], 0
    tracked = await tracked_index(db)
    own = repo_key(source_url)
    new = 0
    for ref in refs:
        if own and ref.key == own:
            continue  # a project's own repo page is not a discovery
        result = await upsert_candidate(
            db,
            name=ref.repo,
            context=ref.context,
            source_url=source_url,
            document_id=document_id,
            tier=tier,
            repo_url=ref.url,
            via="report_link",
            tracked=tracked,
        )
        if result == "new":
            new += 1
    return refs, new


def match_repo_for_name(name: str, refs: list[RepoRef]) -> RepoRef | None:
    for ref in refs:
        if names_match(name, ref.repo):
            return ref
    return None


async def scan_documents(db: AsyncSession, limit: int | None = None) -> dict[str, int]:
    """Backfill: run deterministic link discovery over already-stored documents."""
    stmt = select(RawDocument).where(RawDocument.text_body.isnot(None)).order_by(RawDocument.id)
    if limit:
        stmt = stmt.limit(limit)
    docs = (await db.execute(stmt)).scalars().all()
    stats = {"documents": 0, "links": 0, "new_candidates": 0}
    for doc in docs:
        refs, new = await discover_from_text(
            db,
            text=doc.text_body or "",
            source_url=doc.url,
            tier=doc_tier(doc.meta),
            document_id=doc.id,
        )
        stats["documents"] += 1
        stats["links"] += len(refs)
        stats["new_candidates"] += new
    return stats


# ── Review actions ────────────────────────────────────────────────────────────

async def list_candidates(
    db: AsyncSession, status: str = "pending", limit: int = 50
) -> list[CandidateFramework]:
    rows = (await db.execute(
        select(CandidateFramework).where(CandidateFramework.status == status)
    )).scalars().all()
    rows = sorted(
        rows,
        key=lambda c: (
            TIER_RANK.get(c.best_source_tier or "", 0),
            c.mention_count,
            c.last_seen.timestamp() if c.last_seen else 0.0,
        ),
        reverse=True,
    )
    return rows[:limit]


async def _get_pending(db: AsyncSession, candidate_id: int) -> CandidateFramework:
    cand = await db.get(CandidateFramework, candidate_id)
    if cand is None:
        raise ValueError(f"No candidate with id {candidate_id}")
    if cand.status != "pending":
        raise ValueError(f"Candidate {candidate_id} is already {cand.status}")
    return cand


async def approve_candidate(
    db: AsyncSession,
    candidate_id: int,
    *,
    family: str,
    name: str | None = None,
    slug: str | None = None,
    repo_url: str | None = None,
) -> Framework:
    if family not in FAMILIES:
        raise ValueError(f"family must be one of {', '.join(FAMILIES)}")
    cand = await _get_pending(db, candidate_id)
    fw_name = name or cand.name
    fw_slug = slug or slugify(fw_name)
    if not fw_slug:
        raise ValueError("Could not derive a slug; pass --slug")
    if (await db.execute(select(Framework).where(Framework.slug == fw_slug))).scalar_one_or_none():
        raise ValueError(f"Framework slug '{fw_slug}' already exists")
    repo = repo_url or cand.repo_url
    if repo and not repo_key(repo):
        raise ValueError("repo must be a github.com/owner/repo URL")
    aliases = [cand.name] if norm(cand.name) != norm(fw_name) else []
    fw = Framework(
        slug=fw_slug,
        name=fw_name,
        family=family,
        upstream_repo=f"https://github.com/{repo_key(repo)}" if repo else None,
        aliases=aliases,
        status="active",
        first_seen=datetime.now(UTC),
        notes=f"Approved from discovery candidate #{cand.id} (via {cand.discovered_via}).",
    )
    db.add(fw)
    await db.flush()
    cand.status = "approved"
    cand.approved_as_id = fw.id
    cand.reviewed_at = datetime.now(UTC)
    return fw


async def reject_candidate(db: AsyncSession, candidate_id: int, reason: str | None = None) -> None:
    cand = await _get_pending(db, candidate_id)
    cand.status = "rejected"
    cand.reviewed_at = datetime.now(UTC)
    cand.review_note = reason


# ── Gold set and coverage ─────────────────────────────────────────────────────

@dataclass(frozen=True)
class GoldEntry:
    name: str
    repo: str
    evidence: str
    note: str | None = None

    @property
    def key(self) -> str:
        return self.repo.lower()


def load_gold(path: Path) -> tuple[dict[str, Any], list[GoldEntry]]:
    data = yaml.safe_load(path.read_text())
    entries = [
        GoldEntry(
            name=e["name"], repo=e["repo"], evidence=e["evidence"], note=e.get("note")
        )
        for e in data["frameworks"]
    ]
    return {"source": data.get("source", ""), "reviewed": data.get("reviewed", "")}, entries


async def gold_coverage(db: AsyncSession, gold: list[GoldEntry]) -> dict[str, Any]:
    tracked = await tracked_index(db)
    cands = await _all_candidates(db)
    rows: list[dict[str, str]] = []
    for g in gold:
        cand = _find_by_repo(cands, g.key)
        if g.key in tracked.repo_keys:
            state = "tracked"
        elif cand and cand.status == "pending":
            state = "queued"
        elif cand and cand.status == "rejected":
            state = "rejected"
        else:
            state = "missing"
        rows.append({"name": g.name, "repo": g.repo, "evidence": g.evidence, "state": state})
    n = len(rows) or 1
    tracked_n = sum(r["state"] == "tracked" for r in rows)
    queued_n = sum(r["state"] == "queued" for r in rows)
    return {
        "total": len(rows),
        "tracked": tracked_n,
        "queued": queued_n,
        "missing": sum(r["state"] in ("missing", "rejected") for r in rows),
        "recall_tracked": round(tracked_n / n, 3),
        "recall_discovered": round((tracked_n + queued_n) / n, 3),
        "rows": rows,
    }


async def queue_gold(db: AsyncSession, gold: list[GoldEntry]) -> int:
    """Queue gold-set repos that are neither tracked nor already candidates."""
    tracked = await tracked_index(db)
    added = 0
    for g in gold:
        result = await upsert_candidate(
            db,
            name=g.name,
            context=g.note,
            source_url=None,
            document_id=None,
            tier="A",
            repo_url=f"https://github.com/{g.repo}",
            via="gold_set",
            tracked=tracked,
        )
        if result == "new":
            added += 1
    return added
