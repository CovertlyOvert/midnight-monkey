"""CLI entry point: mm <command>

Commands:
  issue-key      Generate and store a new API key
  run-collectors Run all enabled collectors and process new documents
  load-seed      Load seed frameworks from config/seed_frameworks.yaml
  load-mitre     Download and cache MITRE ATT&CK + ATLAS bundles
  migrate        Run Alembic migrations
  stats          Print pipeline statistics
  candidates     Review discovered framework candidates (list|approve|reject|scan|queue-gold)
  coverage       Measure framework discovery recall against the gold set
"""

import asyncio
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
    click.echo(f"  Prefix:  mm_{prefix_8}_...")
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
    from sqlalchemy import select

    from midnight_monkey.config import get_settings
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Framework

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
    from sqlalchemy import select

    from midnight_monkey.config import get_settings
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Source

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
    from sqlalchemy import select

    from midnight_monkey.collectors.github_collector import GitHubCollector
    from midnight_monkey.collectors.mitre_loader import get_mitre_loader
    from midnight_monkey.collectors.rss_collector import RSSCollector
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Framework, Source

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
    from sqlalchemy import select

    from midnight_monkey.extraction.pipeline import ExtractionPipeline
    from midnight_monkey.models.db import Framework, RawDocument

    new_count = 0
    pipeline = ExtractionPipeline(db)

    # Build framework keyword index for RSS attribution (load once, reuse per doc).
    # Includes name, slug-as-phrase, and all aliases so forks/renames are matched.
    all_fw_result = await db.execute(select(Framework))
    all_frameworks = all_fw_result.scalars().all()
    fw_patterns: list[tuple[str, Framework]] = []
    for fw in all_frameworks:
        fw_patterns.append((fw.name.lower(), fw))
        slug_phrase = fw.slug.replace("-", " ")
        if slug_phrase != fw.name.lower():
            fw_patterns.append((slug_phrase, fw))
        for alias in (fw.aliases or []):
            alias_lower = str(alias).lower()
            if alias_lower not in {p for p, _ in fw_patterns}:
                fw_patterns.append((alias_lower, fw))
    # Longest patterns first so "artex-agent" wins over "artex"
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
        _github_kinds = {"github_repo", "github_release", "github_readme", "github_issue", "github_advisory"}
        if tier:
            doc_tier = tier
        elif meta.get("kind") in _github_kinds:
            doc_tier = "A"  # project's own repo/release/readme is tier A per scoring spec
        else:
            doc_tier = meta.get("source_tier", "C")

        # Try to associate with a framework
        framework = None
        doc_url = doc.get("url", "")
        if meta.get("kind") in _github_kinds:
            # For github_repo, use full_name from meta; for other GitHub kinds parse the URL.
            # URL form: https://github.com/{owner}/{repo}/...
            full_name = meta.get("full_name", "")
            if not full_name and "github.com/" in doc_url:
                parts = doc_url.split("github.com/", 1)[-1].split("/")
                if len(parts) >= 2:
                    full_name = f"{parts[0]}/{parts[1]}"
            if full_name:
                repo_name = full_name.split("/")[-1]
                gh_fw_result = await db.execute(
                    select(Framework).where(Framework.upstream_repo.contains(repo_name))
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


# ── enrich-otx ───────────────────────────────────────────────────────────────

@cli.command("enrich-otx")
@click.option("--limit", default=300, show_default=True, help="Max indicators to check per run.")
@click.option("--only-published", is_flag=True, default=False, help="Only enrich published indicators.")
@click.option("--force", is_flag=True, default=False, help="Re-check even recently-checked indicators.")
def enrich_otx(limit: int, only_published: bool, force: bool):
    """Look up indicators in AlienVault OTX and boost confidence for corroborated IOCs.

    Requires OTX_API_KEY in the environment (or .env).  Free tier gives ~10 000
    requests/month; use --limit to stay under budget on large datasets.
    """
    async def _run():
        from midnight_monkey.config import get_settings
        from midnight_monkey.database import AsyncSessionLocal
        from midnight_monkey.enrichment.otx import OTXEnricher

        settings = get_settings()
        otx_key = getattr(settings, "otx_api_key", None)
        try:
            enricher = OTXEnricher(api_key=otx_key)
        except ValueError as exc:
            logger.error("%s", exc)
            sys.exit(1)

        async with AsyncSessionLocal() as db:
            stats = await enricher.enrich(
                db=db,
                limit=limit,
                only_published=only_published,
                force=force,
            )
            await db.commit()

        click.echo(
            f"OTX enrichment complete — "
            f"checked={stats['checked']}  hits={stats['otx_hits']}  "
            f"promoted={stats['promoted']}  skipped_type={stats['skipped_type']}  "
            f"errors={stats['errors']}"
        )

    asyncio.run(_run())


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
    from sqlalchemy import func, select

    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Framework, Indicator, RawDocument, ReviewQueue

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

    click.echo("\nmm pipeline stats")
    click.echo(f"  Frameworks tracked:    {fw_count}")
    click.echo(f"  Documents collected:   {doc_count}")
    click.echo(f"  Indicators (total):    {total_ind}")
    click.echo(f"  Indicators (published):{pub_ind}")
    click.echo(f"  Review queue pending:  {queue_count}\n")




# ── export-public ─────────────────────────────────────────────────────────────

@cli.command("export-public")
@click.option("--out", default=None, help="Output path (default: docs/data/stats.json relative to CWD)")
@click.option("--github", "push_github", is_flag=True,
              help="Push stats.json to GitHub via API instead of writing locally (requires GITHUB_PAT env var)")
def export_public(out: str | None, push_github: bool):
    """Export masked public stats to docs/data/stats.json for the GitHub Pages site."""
    asyncio.run(_export_public(out, push_github))


async def _export_public(out: str | None, push_github: bool = False):
    import json

    from sqlalchemy import case, func, select

    from midnight_monkey.api.masking import mask_value
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Framework, Indicator, RawDocument

    HIGH = 75
    MED = 50

    async with AsyncSessionLocal() as db:
        fw_count = (await db.execute(select(func.count()).select_from(Framework))).scalar_one()
        doc_count = (await db.execute(select(func.count()).select_from(RawDocument))).scalar_one()

        total_pub = (await db.execute(
            select(func.count()).where(Indicator.status == "published")
        )).scalar_one()
        high_pub = (await db.execute(
            select(func.count()).where(Indicator.status == "published", Indicator.confidence >= HIGH)
        )).scalar_one()
        med_pub = (await db.execute(
            select(func.count()).where(
                Indicator.status == "published",
                Indicator.confidence >= MED,
                Indicator.confidence < HIGH,
            )
        )).scalar_one()
        low_pub = (await db.execute(
            select(func.count()).where(
                Indicator.status == "published",
                Indicator.confidence < MED,
            )
        )).scalar_one()

        fw_rows = (await db.execute(
            select(
                Framework.slug,
                Framework.name,
                Framework.family,
                func.count(Indicator.id).label("total"),
                func.sum(case((Indicator.confidence >= HIGH, 1), else_=0)).label("high"),
                func.sum(case(
                    ((Indicator.confidence >= MED) & (Indicator.confidence < HIGH), 1),
                    else_=0,
                )).label("med"),
                func.sum(case((Indicator.confidence < MED, 1), else_=0)).label("low"),
            )
            .join(Indicator, (Indicator.framework_id == Framework.id) & (Indicator.status == "published"))
            .group_by(Framework.slug, Framework.name, Framework.family)
            .order_by(func.count(Indicator.id).desc())
        )).all()

        feed_rows = (await db.execute(
            select(Indicator, Framework.name.label("fw_name"))
            .outerjoin(Framework, Indicator.framework_id == Framework.id)
            .where(Indicator.status == "published")
            .order_by(Indicator.last_seen.desc().nullslast())
            .limit(50)
        )).all()

        # IOC type breakdown
        type_rows = (await db.execute(
            select(Indicator.type, func.count().label("cnt"))
            .where(Indicator.status == "published")
            .group_by(Indicator.type)
            .order_by(func.count().desc())
        )).all()

        # Recent activity counts
        from sqlalchemy import text as sa_text
        recent_24h = (await db.execute(
            sa_text("SELECT count(*) FROM indicators WHERE status='published' AND last_seen >= NOW() - INTERVAL '24 hours'")
        )).scalar()
        recent_7d = (await db.execute(
            sa_text("SELECT count(*) FROM indicators WHERE status='published' AND last_seen >= NOW() - INTERVAL '7 days'")
        )).scalar()

        # Latest CVEs (public identifiers — not masked)
        cve_rows = (await db.execute(
            select(Indicator.value, Indicator.confidence, Indicator.last_seen, Framework.name.label("fw_name"))
            .outerjoin(Framework, Indicator.framework_id == Framework.id)
            .where(Indicator.status == "published", Indicator.type == "cve")
            .order_by(Indicator.last_seen.desc().nullslast())
            .limit(10)
        )).all()

        # Last seen per framework (for coverage freshness)
        fw_last_seen_rows = (await db.execute(
            select(Framework.slug, func.max(Indicator.last_seen).label("last_seen"))
            .join(Indicator, (Indicator.framework_id == Framework.id) & (Indicator.status == "published"))
            .group_by(Framework.slug)
        )).all()
        fw_last_seen = {r.slug: r.last_seen.isoformat() if r.last_seen else None for r in fw_last_seen_rows}

    coverage = [
        {
            "slug": r.slug,
            "name": r.name,
            "family": r.family,
            "total": r.total,
            "high": int(r.high or 0),
            "med": int(r.med or 0),
            "low": int(r.low or 0),
            "last_seen": fw_last_seen.get(r.slug),
        }
        for r in fw_rows
    ]

    feed = []
    for ind, fw_name in feed_rows:
        ts = ind.last_seen or ind.first_seen
        feed.append({
            "ts": ts.isoformat() if ts else None,
            "type": ind.type,
            "value_masked": mask_value(ind.value, ind.type),
            "confidence": ind.confidence,
            "framework": fw_name,
        })

    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "stats": {
            "frameworks": fw_count,
            "indicators": {
                "total": total_pub,
                "high": high_pub,
                "med": med_pub,
                "low": low_pub,
            },
            "source_docs": doc_count,
        },
        "by_type": {r.type: r.cnt for r in type_rows},
        "recent": {
            "h24": int(recent_24h or 0),
            "d7": int(recent_7d or 0),
        },
        "latest_cves": [
            {
                "value": r.value,
                "confidence": r.confidence,
                "framework": r.fw_name,
                "ts": r.last_seen.isoformat() if r.last_seen else None,
            }
            for r in cve_rows
        ],
        "coverage": coverage,
        "feed": feed,
    }

    json_body = json.dumps(payload, indent=2, default=str)

    if push_github:
        _push_to_github(json_body, total_pub, len(coverage))
    else:
        out_path = Path("docs/data/stats.json" if out is None else out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json_body)
        click.secho(
            f"Exported to {out_path}  ({total_pub} published indicators, {len(coverage)} frameworks)",
            fg="green",
        )


def _push_to_github(json_body: str, indicator_count: int, framework_count: int) -> None:
    """Commit docs/data/stats.json to GitHub via the Contents API."""
    import base64
    import json
    import os
    import urllib.request

    pat = os.environ.get("GITHUB_PAT")
    if not pat:
        raise click.ClickException("GITHUB_PAT environment variable is required for --github push")

    repo = "CovertlyOvert/midnight-monkey"
    file_path = "docs/data/stats.json"
    api_url = f"https://api.github.com/repos/{repo}/contents/{file_path}"
    headers = {
        "Authorization": f"token {pat}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "midnight-monkey-export/1.0",
    }

    # Fetch current file SHA (required for update)
    req = urllib.request.Request(api_url, headers=headers)
    try:
        with urllib.request.urlopen(req) as resp:
            current = json.loads(resp.read())
        current_sha = current["sha"]
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            current_sha = None  # New file
        else:
            raise click.ClickException(f"GitHub API error fetching current file: {exc.code} {exc.reason}") from exc

    encoded = base64.b64encode(json_body.encode()).decode()
    put_body = {
        "message": f"chore: update public stats ({indicator_count} indicators, {framework_count} frameworks)",
        "content": encoded,
        "committer": {"name": "midnight-monkey-bot", "email": "noreply@github.com"},
    }
    if current_sha:
        put_body["sha"] = current_sha

    req2 = urllib.request.Request(
        api_url,
        data=json.dumps(put_body).encode(),
        headers=headers,
        method="PUT",
    )
    try:
        with urllib.request.urlopen(req2) as resp:
            result = json.loads(resp.read())
        sha = result.get("content", {}).get("sha", "?")[:7]
        click.secho(
            f"Pushed to GitHub ({indicator_count} indicators, {framework_count} frameworks) sha={sha}",
            fg="green",
        )
    except urllib.error.HTTPError as exc:
        body = exc.read().decode()
        raise click.ClickException(f"GitHub API PUT failed: {exc.code} — {body[:300]}") from exc


# ── list-iocs ─────────────────────────────────────────────────────────────────

@cli.command("list-iocs")
@click.option("--limit", default=50, show_default=True, help="Max rows to return")
@click.option("--type", "ioc_type", default=None,
              help="Filter by type: domain, ipv4, url, sha256, sha1, md5, cve, docker, package")
@click.option("--min-confidence", type=int, default=0, show_default=True,
              help="Minimum confidence score (0–100)")
@click.option("--framework", default=None,
              help="Filter by framework slug or name (partial, case-insensitive)")
@click.option("--status", default="published", show_default=True,
              help="Indicator status: published | review | pending | suppressed")
@click.option("--format", "fmt", type=click.Choice(["table", "csv", "json"]),
              default="table", show_default=True, help="Output format")
def list_iocs(limit: int, ioc_type: str | None, min_confidence: int,
              framework: str | None, status: str, fmt: str):
    """List collected indicators of compromise.

    Examples:

    \b
      mm list-iocs
      mm list-iocs --type domain --min-confidence 75
      mm list-iocs --framework pentagi --limit 100
      mm list-iocs --format csv > iocs.csv
      mm list-iocs --format json | jq '.[].value'
    """
    asyncio.run(_list_iocs(limit, ioc_type, min_confidence, framework, status, fmt))


async def _list_iocs(limit: int, ioc_type: str | None, min_confidence: int,
                     framework: str | None, status: str, fmt: str):
    import json as _json

    from sqlalchemy import select

    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.models.db import Framework, Indicator

    async with AsyncSessionLocal() as db:
        q = (
            select(Indicator, Framework.name.label("fw_name"), Framework.slug.label("fw_slug"))
            .outerjoin(Framework, Indicator.framework_id == Framework.id)
            .where(Indicator.status == status)
            .where(Indicator.confidence >= min_confidence)
        )
        if ioc_type:
            q = q.where(Indicator.type == ioc_type)
        if framework:
            fw_lower = framework.lower()
            q = q.where(
                (Framework.slug.ilike(f"%{fw_lower}%")) |
                (Framework.name.ilike(f"%{fw_lower}%"))
            )
        q = q.order_by(Indicator.last_seen.desc().nullslast()).limit(limit)
        rows = (await db.execute(q)).all()

    if not rows:
        click.echo("No indicators found.")
        return

    records: list[dict[str, Any]] = []
    for ind, fw_name, _ in rows:
        ts = ind.last_seen or ind.first_seen
        records.append({
            "type":       ind.type,
            "value":      ind.value,
            "confidence": ind.confidence,
            "status":     ind.status,
            "framework":  fw_name or "",
            "last_seen":  ts.strftime("%Y-%m-%d %H:%M") if ts else "",
        })

    if fmt == "json":
        click.echo(_json.dumps(records, indent=2))
        return

    if fmt == "csv":
        import csv
        import io
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["type","value","confidence","status","framework","last_seen"])
        w.writeheader()
        w.writerows(records)
        click.echo(buf.getvalue(), nl=False)
        return

    # table
    COL = {"type": 10, "value": 46, "confidence": 4, "framework": 22, "last_seen": 16}
    header = (
        f"{'TYPE':<{COL['type']}}  {'VALUE':<{COL['value']}}  "
        f"{'CONF':>{COL['confidence']}}  {'FRAMEWORK':<{COL['framework']}}  {'LAST SEEN':<{COL['last_seen']}}"
    )
    sep = "  ".join("-" * w for w in COL.values())
    click.echo(header)
    click.echo(sep)
    for r in records:
        val = r["value"]
        if len(val) > COL["value"]:
            val = val[:COL["value"] - 1] + "…"
        fw  = r["framework"]
        if len(fw) > COL["framework"]:
            fw = fw[:COL["framework"] - 1] + "…"
        click.echo(
            f"{r['type']:<{COL['type']}}  {val:<{COL['value']}}  "
            f"{r['confidence']:>{COL['confidence']}}  {fw:<{COL['framework']}}  {r['last_seen']:<{COL['last_seen']}}"
        )
    click.echo(f"\n{len(records)} row(s)  [status={status}, min_confidence={min_confidence}]")


# ── candidates / coverage (framework discovery) ──────────────────────────────

@cli.group("candidates")
def candidates():
    """Review frameworks discovered automatically from collected documents."""


@candidates.command("list")
@click.option("--status", default="pending", show_default=True,
              type=click.Choice(["pending", "approved", "rejected"]))
@click.option("--limit", default=30, show_default=True)
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table", show_default=True)
def candidates_list(status: str, limit: int, fmt: str):
    """List candidates, best source tier and most-mentioned first."""
    asyncio.run(_candidates_list(status, limit, fmt))


async def _candidates_list(status: str, limit: int, fmt: str):
    import json

    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.discovery.service import list_candidates

    async with AsyncSessionLocal() as db:
        rows = await list_candidates(db, status=status, limit=limit)
        records: list[dict[str, Any]] = [
            {
                "id": c.id,
                "name": c.name,
                "repo": (c.repo_url or "").removeprefix("https://github.com/"),
                "tier": c.best_source_tier or "-",
                "mentions": c.mention_count,
                "via": c.discovered_via,
                "last_seen": c.last_seen.strftime("%Y-%m-%d") if c.last_seen else "",
            }
            for c in rows
        ]
    if fmt == "json":
        click.echo(json.dumps(records, indent=2))
        return
    click.echo(f"{'ID':>4}  {'NAME':<24} {'REPO':<34} {'TIER':<4} {'MENTIONS':>8}  {'VIA':<12} LAST SEEN")
    for r in records:
        click.echo(
            f"{r['id']:>4}  {r['name'][:24]:<24} {r['repo'][:34]:<34} {r['tier']:<4} "
            f"{r['mentions']:>8}  {r['via']:<12} {r['last_seen']}"
        )
    click.echo(f"\n{len(records)} {status} candidate(s)")


@candidates.command("approve")
@click.argument("candidate_id", type=int)
@click.option("--family", required=True, type=click.Choice(["agentic_offense", "ai_system_attack"]))
@click.option("--name", default=None, help="Display name (default: candidate name)")
@click.option("--slug", default=None, help="URL slug (default: derived from name)")
@click.option("--repo", default=None, help="GitHub repo URL (default: the candidate's)")
def candidates_approve(candidate_id: int, family: str, name: str | None, slug: str | None, repo: str | None):
    """Promote a candidate to a tracked, active framework (collected and published)."""
    asyncio.run(_candidates_approve(candidate_id, family, name, slug, repo))


async def _candidates_approve(candidate_id: int, family: str, name: str | None,
                              slug: str | None, repo: str | None):
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.discovery.service import approve_candidate

    async with AsyncSessionLocal() as db:
        try:
            fw = await approve_candidate(
                db, candidate_id, family=family, name=name, slug=slug, repo_url=repo
            )
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        await db.commit()
    click.echo(f"Approved candidate {candidate_id} as framework '{fw.slug}' ({fw.family}, {fw.status}).")
    if not fw.upstream_repo:
        click.echo("Note: no repo set, so the GitHub collector will skip it. Re-run with --repo.")


@candidates.command("reject")
@click.argument("candidate_id", type=int)
@click.option("--reason", default=None, help="Why (kept for audit)")
def candidates_reject(candidate_id: int, reason: str | None):
    """Reject a candidate so it stops appearing in the queue."""
    asyncio.run(_candidates_reject(candidate_id, reason))


async def _candidates_reject(candidate_id: int, reason: str | None):
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.discovery.service import reject_candidate

    async with AsyncSessionLocal() as db:
        try:
            await reject_candidate(db, candidate_id, reason)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        await db.commit()
    click.echo(f"Rejected candidate {candidate_id}.")


@candidates.command("scan")
@click.option("--limit", type=int, default=None, help="Only scan the first N stored documents")
def candidates_scan(limit: int | None):
    """Backfill: find repo links in already-collected documents (no LLM, no network)."""
    asyncio.run(_candidates_scan(limit))


async def _candidates_scan(limit: int | None):
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.discovery.service import scan_documents

    async with AsyncSessionLocal() as db:
        stats = await scan_documents(db, limit)
        await db.commit()
    click.echo(
        f"Scanned {stats['documents']} document(s): {stats['links']} qualifying repo link(s), "
        f"{stats['new_candidates']} new candidate(s)."
    )


@candidates.command("queue-gold")
def candidates_queue_gold():
    """Queue gold-set frameworks that are not tracked yet, for review."""
    asyncio.run(_candidates_queue_gold())


async def _candidates_queue_gold():
    from midnight_monkey.config import get_settings
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.discovery.service import load_gold, queue_gold

    _, gold = load_gold(get_settings().config_dir / "gold_frameworks.yaml")
    async with AsyncSessionLocal() as db:
        added = await queue_gold(db, gold)
        await db.commit()
    click.echo(f"Queued {added} gold-set framework(s) for review.")


@cli.command("coverage")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output")
def coverage(as_json: bool):
    """Framework discovery recall against config/gold_frameworks.yaml."""
    asyncio.run(_coverage(as_json))


async def _coverage(as_json: bool):
    import json

    from midnight_monkey.config import get_settings
    from midnight_monkey.database import AsyncSessionLocal
    from midnight_monkey.discovery.service import gold_coverage, load_gold

    meta, gold = load_gold(get_settings().config_dir / "gold_frameworks.yaml")
    async with AsyncSessionLocal() as db:
        result = await gold_coverage(db, gold)
    if as_json:
        click.echo(json.dumps({**result, "gold_source": meta["source"]}, indent=2))
        return
    click.echo("\nmm discovery coverage (gold set: in-the-wild offensive AI frameworks)")
    click.echo(f"  Source: {meta['source']}")
    for r in result["rows"]:
        click.echo(f"  {r['state']:<9} {r['name']:<18} {r['repo']:<34} [{r['evidence']}]")
    click.echo(
        f"\n  Tracked:    {result['tracked']}/{result['total']}  ({result['recall_tracked']:.0%})"
        f"\n  Discovered: {result['tracked'] + result['queued']}/{result['total']}"
        f"  ({result['recall_discovered']:.0%}, includes queued for review)\n"
    )



if __name__ == "__main__":
    cli()
