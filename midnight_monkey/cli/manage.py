"""CLI entry point: mm <command>

Commands:
  issue-key      Generate and store a new API key
  run-collectors Run all enabled collectors and process new documents
  load-seed      Load seed frameworks from config/seed_frameworks.yaml
  load-mitre     Download and cache MITRE ATT&CK + ATLAS bundles
  migrate        Run Alembic migrations
  stats          Print pipeline statistics
"""

import asyncio
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path

import click
import yaml

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("mm.cli")


@click.group()
def cli():
    """AI Adversary Intel Feed — management CLI."""
    pass


# ── issue-key ─────────────────────────────────────────────────────────────────

@cli.command("issue-key")
@click.option("--name", required=True, help="Human-readable label for this key")
@click.option("--scopes", default="feed:read", show_default=True,
              help="Comma-separated scopes: feed:read,taxii:read,admin,subscribe")
@click.option("--admin", "is_admin", is_flag=True, help="Grant admin scope (shortcut)")
@click.option("--expires-days", type=int, default=None, help="Days until expiry (omit for no expiry)")
@click.option("--confidence-floor", type=int, default=0, show_default=True,
              help="Minimum confidence score this key can see")
def issue_key(name: str, scopes: str, is_admin: bool, expires_days: int | None, confidence_floor: int):
    """Generate a new API key and print it once."""
    asyncio.run(_issue_key(name, scopes, is_admin, expires_days, confidence_floor))


async def _issue_key(name: str, scopes_str: str, is_admin: bool, expires_days: int | None, confidence_floor: int):
    from midnight_monkey.api.auth import generate_api_key
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import ApiKey

    scope_list = [s.strip() for s in scopes_str.split(",") if s.strip()]
    if is_admin and "admin" not in scope_list:
        scope_list.append("admin")
    if is_admin and "feed:read" not in scope_list:
        scope_list.append("feed:read")

    full_key, prefix_8, key_hash = generate_api_key()

    expires_at = None
    if expires_days:
        from datetime import timedelta
        expires_at = datetime.now(UTC) + timedelta(days=expires_days)

    async with AsyncSessionLocal() as db:
        api_key = ApiKey(
            name=name,
            prefix=prefix_8,
            key_hash=key_hash,
            scopes=scope_list,
            min_confidence_floor=confidence_floor,
            expires_at=expires_at,
        )
        db.add(api_key)
        await db.commit()

    click.echo("\n" + "=" * 60)
    click.echo(f"  API Key created for: {name}")
    click.echo(f"  Prefix:  aif_{prefix_8}_...")
    click.echo(f"  Scopes:  {', '.join(scope_list)}")
    click.echo(f"  Expires: {expires_at or 'never'}")
    click.echo("=" * 60)
    click.secho(f"\n  Key (shown once — save it now):\n\n  {full_key}\n", fg="green", bold=True)
    click.echo("=" * 60 + "\n")


# ── load-seed ─────────────────────────────────────────────────────────────────

@cli.command("load-seed")
@click.option("--force", is_flag=True, help="Update existing frameworks")
def load_seed(force: bool):
    """Load seed frameworks from config/seed_frameworks.yaml."""
    asyncio.run(_load_seed(force))


async def _load_seed(force: bool):
    from midnight_monkey.config import get_settings
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Framework
    from sqlalchemy import select

    settings = get_settings()
    seed_path = settings.config_dir / "seed_frameworks.yaml"

    with seed_path.open() as f:
        data = yaml.safe_load(f)

    frameworks = data.get("frameworks", [])
    added = updated = skipped = 0

    async with AsyncSessionLocal() as db:
        for fw_data in frameworks:
            result = await db.execute(select(Framework).where(Framework.slug == fw_data["slug"]))
            existing = result.scalar_one_or_none()

            if existing:
                if force:
                    existing.name = fw_data["name"]
                    existing.family = fw_data["family"]
                    existing.upstream_repo = fw_data.get("upstream_repo")
                    existing.status = fw_data.get("status", "candidate")
                    existing.notes = fw_data.get("notes", "").strip()
                    updated += 1
                else:
                    skipped += 1
            else:
                fw = Framework(
                    slug=fw_data["slug"],
                    name=fw_data["name"],
                    family=fw_data["family"],
                    upstream_repo=fw_data.get("upstream_repo"),
                    status=fw_data.get("status", "candidate"),
                    notes=fw_data.get("notes", "").strip() if fw_data.get("notes") else None,
                    first_seen=datetime.now(UTC),
                )
                db.add(fw)
                added += 1
        await db.commit()

    click.echo(f"Seed frameworks: {added} added, {updated} updated, {skipped} skipped.")


# ── load-sources ──────────────────────────────────────────────────────────────

@cli.command("load-sources")
def load_sources():
    """Load RSS source list from config/sources.yaml."""
    asyncio.run(_load_sources())


async def _load_sources():
    from midnight_monkey.config import get_settings
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Source
    from sqlalchemy import select

    settings = get_settings()
    with (settings.config_dir / "sources.yaml").open() as f:
        data = yaml.safe_load(f)

    added = updated = 0
    async with AsyncSessionLocal() as db:
        for s in data.get("sources", []):
            result = await db.execute(select(Source).where(Source.url == s["url"]))
            existing = result.scalar_one_or_none()
            if existing:
                existing.name = s["name"]
                existing.tier = s["tier"]
                existing.poll_minutes = s.get("poll_minutes", 360)
                updated += 1
            else:
                db.add(Source(
                    name=s["name"],
                    url=s["url"],
                    tier=s["tier"],
                    kind=s.get("kind", "rss"),
                    poll_minutes=s.get("poll_minutes", 360),
                ))
                added += 1
        await db.commit()

    click.echo(f"Sources: {added} added, {updated} updated.")


# ── load-mitre ────────────────────────────────────────────────────────────────

@cli.command("load-mitre")
@click.option("--refresh", is_flag=True, help="Force re-download (ignore cache)")
def load_mitre(refresh: bool):
    """Download and cache MITRE ATT&CK and ATLAS STIX bundles."""
    asyncio.run(_load_mitre(refresh))


async def _load_mitre(refresh: bool):
    from midnight_monkey.collectors.mitre_loader import get_mitre_loader
    loader = get_mitre_loader()
    if refresh:
        loader.refresh_cache()
    await loader.load()
    click.echo(f"ATT&CK techniques: {len(loader.attack_technique_ids)}")
    click.echo(f"ATLAS techniques:  {len(loader.atlas_technique_ids)}")


# ── run-collectors ────────────────────────────────────────────────────────────

@cli.command("run-collectors")
@click.option("--only", default=None, help="Only run this collector: github|rss")
def run_collectors(only: str | None):
    """Fetch new documents and run the extraction pipeline."""
    asyncio.run(_run_collectors(only))


async def _run_collectors(only: str | None):
    from midnight_monkey.collectors.github_collector import GitHubCollector
    from midnight_monkey.collectors.mitre_loader import get_mitre_loader
    from midnight_monkey.collectors.rss_collector import RSSCollector
    from midnight_monkey.config import get_settings
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.extraction.pipeline import ExtractionPipeline
    from midnight_monkey.models.db import Framework, RawDocument, Source
    from sqlalchemy import select

    settings = get_settings()

    # Ensure MITRE is loaded
    mitre = get_mitre_loader()
    if not mitre.attack_technique_ids:
        logger.info("Loading MITRE bundles...")
        await mitre.load()

    async with AsyncSessionLocal() as db:
        total_new = 0

        # GitHub collector
        if only in (None, "github"):
            fw_result = await db.execute(
                select(Framework).where(Framework.upstream_repo.isnot(None))
            )
            frameworks = fw_result.scalars().all()
            fw_dicts = [
                {"slug": fw.slug, "upstream_repo": fw.upstream_repo, "name": fw.name}
                for fw in frameworks
            ]
            gh = GitHubCollector(fw_dicts)
            try:
                docs = await gh.collect()
                new_count = await _store_and_process_docs(db, docs, tier="A")
                total_new += new_count
                click.echo(f"GitHub: {len(docs)} fetched, {new_count} new")
            finally:
                await gh.aclose()

        # RSS collector
        if only in (None, "rss"):
            src_result = await db.execute(
                select(Source).where(Source.kind == "rss", Source.enabled == True)  # noqa: E712
            )
            sources = src_result.scalars().all()
            src_dicts = [
                {"id": s.id, "name": s.name, "url": s.url, "tier": s.tier, "kind": s.kind, "enabled": s.enabled}
                for s in sources
            ]
            rss = RSSCollector(src_dicts)
            try:
                docs = await rss.collect()
                new_count = await _store_and_process_docs(db, docs, tier=None)  # tier from meta
                total_new += new_count
                click.echo(f"RSS:    {len(docs)} fetched, {new_count} new")
            finally:
                await rss.aclose()

        await db.commit()
        click.echo(f"\nTotal new documents processed: {total_new}")


async def _store_and_process_docs(db, docs: list[dict], tier: str | None) -> int:
    from midnight_monkey.extraction.pipeline import ExtractionPipeline
    from midnight_monkey.models.db import Framework, RawDocument
    from sqlalchemy import select

    new_count = 0
    pipeline = ExtractionPipeline(db)

    # Build framework keyword index for RSS attribution (load once, reuse per doc)
    all_fw_result = await db.execute(select(Framework))
    all_frameworks = all_fw_result.scalars().all()
    # (pattern_lower, framework) sorted longest-first so more specific names win
    fw_patterns: list[tuple[str, Framework]] = []
    for fw in all_frameworks:
        fw_patterns.append((fw.name.lower(), fw))
        slug_phrase = fw.slug.replace("-", " ")
        if slug_phrase != fw.name.lower():
            fw_patterns.append((slug_phrase, fw))
    fw_patterns.sort(key=lambda x: len(x[0]), reverse=True)

    for doc in docs:
        # Dedup by content hash
        result = await db.execute(
            select(RawDocument).where(RawDocument.content_sha256 == doc["content_sha256"])
        )
        if result.scalar_one_or_none():
            continue  # Already processed

        raw_doc = RawDocument(**doc)
        db.add(raw_doc)
        await db.flush()
        new_count += 1

        # Determine source tier — framework GitHub repos are tier A by spec
        meta = doc.get("meta", {})
        if tier:
            doc_tier = tier
        elif meta.get("kind") == "github_repo":
            doc_tier = "A"  # project's own repo/release is tier A per scoring spec
        else:
            doc_tier = meta.get("source_tier", "C")

        # Try to associate with a framework
        framework = None
        if meta.get("kind") == "github_repo":
            full_name = meta.get("full_name", "")
            gh_fw_result = await db.execute(
                select(Framework).where(Framework.upstream_repo.contains(full_name.split("/")[-1]))
            )
            framework = gh_fw_result.scalar_one_or_none()
        elif meta.get("kind") == "rss_entry" and fw_patterns:
            # Keyword-match article text against tracked framework names.
            # Attribute only when exactly one framework is mentioned to avoid false
            # positives from comparison articles that discuss multiple tools.
            haystack = (doc.get("text_body", "") or "").lower()
            matched_ids: list[int] = []
            matched_fw: list[Framework] = []
            for pattern, fw in fw_patterns:
                if fw.id not in matched_ids and pattern in haystack:
                    matched_ids.append(fw.id)
                    matched_fw.append(fw)
            if len(matched_fw) == 1:
                framework = matched_fw[0]
                logger.debug(
                    "RSS attribution: doc → framework %s (%s)",
                    framework.name, meta.get("title", "")[:60],
                )

        # Run extraction
        if doc.get("text_body"):
            try:
                stats = await pipeline.process_document(
                    document_id=raw_doc.id,
                    source_text=doc["text_body"],
                    source_url=doc.get("url", ""),
                    source_tier=doc_tier,
                    framework=framework,
                )
                logger.debug("Processed doc %d: %s", raw_doc.id, stats)
            except Exception as exc:
                logger.error("Pipeline error for doc %d: %s", raw_doc.id, exc)

    return new_count


# ── migrate ───────────────────────────────────────────────────────────────────

@cli.command("migrate")
def migrate():
    """Run Alembic database migrations."""
    import subprocess
    result = subprocess.run(["alembic", "upgrade", "head"], check=False)
    sys.exit(result.returncode)


# ── stats ─────────────────────────────────────────────────────────────────────

@cli.command("stats")
def stats():
    """Print current pipeline statistics."""
    asyncio.run(_stats())


async def _stats():
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Framework, Indicator, RawDocument, ReviewQueue
    from sqlalchemy import func, select

    async with AsyncSessionLocal() as db:
        fw_count = (await db.execute(select(func.count()).select_from(Framework))).scalar()
        doc_count = (await db.execute(select(func.count()).select_from(RawDocument))).scalar()
        total_ind = (await db.execute(select(func.count()).select_from(Indicator))).scalar()
        pub_ind = (await db.execute(
            select(func.count()).where(Indicator.status == "published")
        )).scalar()
        queue_count = (await db.execute(
            select(func.count()).where(ReviewQueue.decision.is_(None))
        )).scalar()

    click.echo(f"\naif pipeline stats")
    click.echo(f"  Frameworks tracked:    {fw_count}")
    click.echo(f"  Documents collected:   {doc_count}")
    click.echo(f"  Indicators (total):    {total_ind}")
    click.echo(f"  Indicators (published):{pub_ind}")
    click.echo(f"  Review queue pending:  {queue_count}\n")


if __name__ == "__main__":
    cli()
