"""Authenticated feed endpoints: STIX bundle, CSV, JSON."""

import csv
import io
import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.api.deps import feed_read_key, get_db
from midnight_monkey.models.db import ApiKey, Indicator
from midnight_monkey.stix_builder.builder import build_bundle

router = APIRouter(prefix="/feeds", tags=["feeds"])


def _parse_since(since: str | None) -> datetime | None:
    if not since:
        return None
    try:
        return datetime.fromisoformat(since).replace(tzinfo=UTC)
    except ValueError:
        return None


async def _query_indicators(
    db: AsyncSession,
    min_confidence: int,
    since: datetime | None,
    api_key: ApiKey,
) -> list[Indicator]:
    effective_min = max(min_confidence, api_key.min_confidence_floor)
    stmt = (
        select(Indicator)
        .where(
            Indicator.status == "published",
            Indicator.confidence >= effective_min,
        )
        .order_by(Indicator.last_seen.desc())
    )
    if since:
        stmt = stmt.where(Indicator.last_seen >= since)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.get("/stix/latest.json", summary="STIX 2.1 bundle of published indicators")
async def stix_feed(
    min_confidence: int = Query(default=50, ge=0, le=100),
    since: str | None = Query(default=None, description="ISO-8601 datetime filter"),
    db: AsyncSession = Depends(get_db),
    api_key: ApiKey = Depends(feed_read_key),
):
    since_dt = _parse_since(since)
    indicators = await _query_indicators(db, min_confidence, since_dt, api_key)
    bundle = build_bundle(indicators)
    bundle_json = bundle.serialize(pretty=False)

    etag = f'"{hash(bundle_json)}"'
    return Response(
        content=bundle_json,
        media_type="application/stix+json",
        headers={
            "ETag": etag,
            "Cache-Control": "no-store",
            "X-AIF-Indicator-Count": str(len(bundle.objects) - 1),  # minus identity object
        },
    )


@router.get("/iocs.csv", summary="CSV feed of published IOCs")
async def csv_feed(
    min_confidence: int = Query(default=50, ge=0, le=100),
    since: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    api_key: ApiKey = Depends(feed_read_key),
):
    since_dt = _parse_since(since)
    indicators = await _query_indicators(db, min_confidence, since_dt, api_key)

    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=["type", "value", "confidence", "class", "framework_id", "first_seen", "last_seen", "extraction_mode"],
    )
    writer.writeheader()
    for ind in indicators:
        writer.writerow({
            "type": ind.type,
            "value": ind.value,
            "confidence": ind.confidence,
            "class": ind.class_,
            "framework_id": ind.framework_id,
            "first_seen": ind.first_seen.isoformat() if ind.first_seen else "",
            "last_seen": ind.last_seen.isoformat() if ind.last_seen else "",
            "extraction_mode": ind.extraction_mode or "",
        })

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="mm-iocs-{datetime.now(UTC).strftime("%Y%m%d")}.csv"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/iocs.json", summary="JSON feed of published IOCs")
async def json_feed(
    min_confidence: int = Query(default=50, ge=0, le=100),
    since: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    api_key: ApiKey = Depends(feed_read_key),
):
    since_dt = _parse_since(since)
    indicators = await _query_indicators(db, min_confidence, since_dt, api_key)

    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "count": len(indicators),
        "indicators": [
            {
                "type": ind.type,
                "value": ind.value,
                "confidence": ind.confidence,
                "class": ind.class_,
                "framework_id": ind.framework_id,
                "first_seen": ind.first_seen.isoformat() if ind.first_seen else None,
                "last_seen": ind.last_seen.isoformat() if ind.last_seen else None,
                "extraction_mode": ind.extraction_mode,
                "grounded": ind.grounded,
            }
            for ind in indicators
        ],
    }
    return Response(
        content=json.dumps(payload),
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )
