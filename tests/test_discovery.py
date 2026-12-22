"""Tests for automated framework discovery (repo links, candidates, review, coverage)."""

import time
from pathlib import Path

import pytest
from sqlalchemy import select

from midnight_monkey.discovery.repo_links import (
    extract_repo_links,
    has_offensive_ai_context,
    refang,
    repo_key,
)
from midnight_monkey.discovery.service import (
    approve_candidate,
    better_tier,
    discover_from_text,
    gold_coverage,
    list_candidates,
    load_gold,
    names_match,
    queue_gold,
    reject_candidate,
    scan_documents,
    upsert_candidate,
)
from midnight_monkey.models.db import CandidateFramework, Framework, RawDocument

GOLD_PATH = Path(__file__).parent.parent / "config" / "gold_frameworks.yaml"

REPORT = (
    "Researchers observed a threat actor using an agentic AI framework for offensive "
    "operations. The LLM-driven tool automates exploitation and reconnaissance "
    "(https://github.com/0x4m4/hexstrike-ai) against Japanese firms."
)


# ── Link extraction ───────────────────────────────────────────────────────────

def test_extracts_gated_repo_link():
    refs = extract_repo_links(REPORT)
    assert [r.key for r in refs] == ["0x4m4/hexstrike-ai"]
    assert refs[0].url == "https://github.com/0x4m4/hexstrike-ai"


def test_link_without_ai_offense_context_is_ignored():
    text = "See the changelog at https://github.com/psf/requests for release notes."
    assert extract_repo_links(text) == []
    assert [r.key for r in extract_repo_links(text, gate=False)] == ["psf/requests"]


def test_refangs_defanged_links():
    text = "An AI agent for pentest and exploit work: hxxps://github[.]com/usestrix/strix."
    assert refang(text).count("https://github.com/") == 1
    assert [r.key for r in extract_repo_links(text)] == ["usestrix/strix"]


def test_strips_git_suffix_trailing_punctuation_and_paths():
    text = (
        "The LLM agent for red team attack automation is at "
        "https://github.com/GreyDGL/PentestGPT.git, and also "
        "https://github.com/GreyDGL/PentestGPT/blob/main/README.md."
    )
    assert [r.key for r in extract_repo_links(text)] == ["greydgl/pentestgpt"]


@pytest.mark.parametrize("path", ["topics/pentest", "sponsors/foo", "settings/profile", "marketplace/x"])
def test_reserved_owner_paths_are_not_repos(path):
    text = f"AI agent attack tooling listed at https://github.com/{path}"
    assert extract_repo_links(text) == []


def test_dedupes_repeated_links():
    text = REPORT + " " + REPORT
    assert len(extract_repo_links(text)) == 1


def test_non_github_and_malformed_urls_are_ignored():
    text = (
        "AI agent exploit tool: https://evilgithub.com/a/b javascript:alert(1) "
        "https://github.com/ https://github.com/-bad/repo https://notgithub.com/x/y"
    )
    assert extract_repo_links(text, gate=False) == []


def test_hostile_input_is_fast():
    text = ("https://github.com/" + "a" * 5000 + " ") * 200 + "[.]" * 20000
    start = time.perf_counter()
    extract_repo_links(text)
    assert time.perf_counter() - start < 2.0


def test_repo_key_normalises_urls_and_slugs():
    assert repo_key("https://github.com/NousResearch/hermes-agent/") == "nousresearch/hermes-agent"
    assert repo_key("openclaw/openclaw") == "openclaw/openclaw"
    assert repo_key("https://example.com/x/y") is None
    assert repo_key(None) is None


def test_context_gate_needs_both_ai_and_offense():
    assert has_offensive_ai_context("an LLM agent that automates pentest recon")
    assert not has_offensive_ai_context("an LLM agent for summarising meeting notes")
    assert not has_offensive_ai_context("a classic exploit for a router")


# ── Name matching ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("a,b", [
    ("HexStrike AI", "hexstrike-ai"),
    ("Hermes Agent", "hermes-agent"),
    ("ARTEX", "artex"),
    ("PentestGPT", "pentestgpt"),
])
def test_names_match(a, b):
    assert names_match(a, b)


@pytest.mark.parametrize("a,b", [("strix", "strixhalo"), ("AI", "ai-tools"), ("garak", "pentagi"), ("", "x")])
def test_names_do_not_match(a, b):
    assert not names_match(a, b)


def test_better_tier():
    assert better_tier(None, "C") == "C"
    assert better_tier("C", "A") == "A"
    assert better_tier("A", "D") == "A"


# ── Candidate upserts ─────────────────────────────────────────────────────────

async def test_discover_creates_candidate_and_counts_mentions(db_session):
    refs, new = await discover_from_text(
        db_session, text=REPORT, source_url="https://x.test/report", tier="B", document_id=None
    )
    assert len(refs) == 1 and new == 1
    refs, new = await discover_from_text(
        db_session, text=REPORT, source_url="https://y.test/other", tier="A", document_id=None
    )
    assert new == 0
    cand = (await db_session.execute(select(CandidateFramework))).scalar_one()
    assert cand.mention_count == 2
    assert cand.best_source_tier == "A"
    assert cand.repo_url == "https://github.com/0x4m4/hexstrike-ai"
    assert cand.discovered_via == "report_link"


async def test_own_repo_page_is_not_a_discovery(db_session):
    _, new = await discover_from_text(
        db_session,
        text=REPORT,
        source_url="https://github.com/0x4m4/hexstrike-ai/blob/main/README.md",
        tier="A",
        document_id=None,
    )
    assert new == 0


async def test_tracked_frameworks_are_never_candidates(db_session):
    db_session.add(Framework(
        slug="pentagi", name="PentAGI", family="agentic_offense",
        upstream_repo="https://github.com/vxcontrol/pentagi", status="active",
    ))
    await db_session.flush()
    by_repo = await upsert_candidate(
        db_session, name="whatever", context=None, source_url=None, document_id=None,
        tier="A", repo_url="https://github.com/vxcontrol/pentagi",
    )
    by_name = await upsert_candidate(
        db_session, name="pentagi", context=None, source_url=None, document_id=None, tier="A",
    )
    assert (by_repo, by_name) == ("tracked", "tracked")
    assert (await db_session.execute(select(CandidateFramework))).first() is None


async def test_llm_mention_and_repo_link_merge_into_one_candidate(db_session):
    await upsert_candidate(
        db_session, name="HexStrike AI", context="mention", source_url=None,
        document_id=None, tier="C",
    )
    result = await upsert_candidate(
        db_session, name="hexstrike-ai", context=None, source_url=None, document_id=None,
        tier="A", repo_url="https://github.com/0x4m4/hexstrike-ai", via="report_link",
    )
    assert result == "updated"
    cand = (await db_session.execute(select(CandidateFramework))).scalar_one()
    assert cand.name == "HexStrike AI"
    assert cand.repo_url == "https://github.com/0x4m4/hexstrike-ai"
    assert cand.best_source_tier == "A"
    assert cand.mention_count == 2


async def test_same_name_different_repo_is_not_merged(db_session):
    await upsert_candidate(
        db_session, name="strix", context=None, source_url=None, document_id=None,
        tier="A", repo_url="https://github.com/usestrix/strix",
    )
    result = await upsert_candidate(
        db_session, name="strix", context=None, source_url=None, document_id=None,
        tier="C", repo_url="https://github.com/impostor/strix",
    )
    assert result == "new"
    names = sorted(c.name for c in (await db_session.execute(select(CandidateFramework))).scalars())
    assert names == ["impostor/strix", "strix"]


# ── Review actions ────────────────────────────────────────────────────────────

async def _candidate(db, name="HexStrike AI", repo="https://github.com/0x4m4/hexstrike-ai"):
    await upsert_candidate(
        db, name=name, context=None, source_url=None, document_id=None, tier="A", repo_url=repo,
    )
    return (await db.execute(select(CandidateFramework))).scalars().all()[-1]


async def test_approve_creates_active_framework(db_session):
    cand = await _candidate(db_session)
    fw = await approve_candidate(db_session, cand.id, family="agentic_offense", slug="hexstrike-ai")
    assert fw.status == "active"
    assert fw.upstream_repo == "https://github.com/0x4m4/hexstrike-ai"
    assert fw.slug == "hexstrike-ai"
    assert cand.status == "approved" and cand.approved_as_id == fw.id
    assert cand.reviewed_at is not None


async def test_approve_alias_only_when_name_really_differs(db_session):
    same = await _candidate(db_session, name="hexstrike-ai")
    fw = await approve_candidate(db_session, same.id, family="agentic_offense", name="HexStrike AI")
    assert fw.aliases == []  # identical after normalisation
    other = await _candidate(db_session, name="cs-ai", repo="https://github.com/AIPentest/CyberStrikeAI")
    fw2 = await approve_candidate(db_session, other.id, family="agentic_offense", name="CyberStrikeAI")
    assert fw2.aliases == ["cs-ai"]


async def test_approve_rejects_bad_input(db_session):
    cand = await _candidate(db_session)
    with pytest.raises(ValueError, match="family"):
        await approve_candidate(db_session, cand.id, family="nonsense")
    with pytest.raises(ValueError, match="repo"):
        await approve_candidate(db_session, cand.id, family="agentic_offense", repo_url="https://evil.test/x")
    with pytest.raises(ValueError, match="No candidate"):
        await approve_candidate(db_session, 9999, family="agentic_offense")


async def test_approve_blocks_duplicate_slug_and_double_review(db_session):
    first = await _candidate(db_session)
    await approve_candidate(db_session, first.id, family="agentic_offense", slug="dup")
    second = await _candidate(db_session, name="Other", repo="https://github.com/o/other")
    with pytest.raises(ValueError, match="already exists"):
        await approve_candidate(db_session, second.id, family="agentic_offense", slug="dup")
    with pytest.raises(ValueError, match="already approved"):
        await approve_candidate(db_session, first.id, family="agentic_offense", slug="dup2")


async def test_reject_keeps_audit_note(db_session):
    cand = await _candidate(db_session)
    await reject_candidate(db_session, cand.id, "defensive scanner, out of scope")
    assert cand.status == "rejected"
    assert cand.review_note == "defensive scanner, out of scope"
    assert await list_candidates(db_session, status="pending") == []


async def test_list_orders_by_tier_then_mentions(db_session):
    await upsert_candidate(db_session, name="low", context=None, source_url=None,
                           document_id=None, tier="C")
    await upsert_candidate(db_session, name="high", context=None, source_url=None,
                           document_id=None, tier="A")
    rows = await list_candidates(db_session)
    assert [c.name for c in rows] == ["high", "low"]


# ── Backfill scan ─────────────────────────────────────────────────────────────

async def test_scan_documents_backfills_from_stored_docs(db_session):
    db_session.add_all([
        RawDocument(id=1, url="https://vendor.test/a", content_sha256="a" * 64, text_body=REPORT,
                    meta={"kind": "rss_entry", "source_tier": "A"}),
        RawDocument(id=2, url="https://vendor.test/b", content_sha256="b" * 64, text_body="nothing here",
                    meta={"kind": "rss_entry", "source_tier": "B"}),
        RawDocument(id=3, url="https://vendor.test/c", content_sha256="c" * 64, text_body=None, meta=None),
    ])
    await db_session.flush()
    stats = await scan_documents(db_session)
    assert stats == {"documents": 2, "links": 1, "new_candidates": 1}


# ── Gold set and coverage ─────────────────────────────────────────────────────

def test_gold_file_loads_and_is_well_formed():
    meta, gold = load_gold(GOLD_PATH)
    assert len(gold) == 10
    assert meta["source"]
    assert all(g.evidence in ("confirmed", "observed") for g in gold)
    assert len({g.key for g in gold}) == len(gold)


async def test_coverage_tracked_queued_missing(db_session):
    _, gold = load_gold(GOLD_PATH)
    db_session.add(Framework(
        slug="pentagi", name="PentAGI", family="agentic_offense",
        upstream_repo="https://github.com/vxcontrol/pentagi", status="active",
    ))
    await db_session.flush()
    before = await gold_coverage(db_session, gold)
    assert (before["tracked"], before["queued"], before["missing"]) == (1, 0, 9)
    assert before["recall_tracked"] == 0.1

    added = await queue_gold(db_session, gold)
    assert added == 9
    assert await queue_gold(db_session, gold) == 0  # idempotent

    after = await gold_coverage(db_session, gold)
    assert (after["tracked"], after["queued"], after["missing"]) == (1, 9, 0)
    assert after["recall_discovered"] == 1.0


async def test_approving_gold_candidate_moves_it_to_tracked(db_session):
    _, gold = load_gold(GOLD_PATH)
    await queue_gold(db_session, gold)
    strix = next(c for c in await list_candidates(db_session, limit=50) if c.name == "Strix")
    await approve_candidate(db_session, strix.id, family="agentic_offense")
    cov = await gold_coverage(db_session, gold)
    states = {r["name"]: r["state"] for r in cov["rows"]}
    assert states["Strix"] == "tracked"
