"""Public API routes for framework data (no raw indicator values)."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.api.deps import get_db
from midnight_monkey.models.db import Framework, Indicator, TTPMapping

router = APIRouter(prefix="/api/v1", tags=["frameworks"])


class ConfidenceDistribution(BaseModel):
    high: int    # >= 75
    medium: int  # 50-74
    low: int     # < 50


class FrameworkSummary(BaseModel):
    slug: str
    name: str
    family: str
    status: str
    upstream_repo: str | None
    indicator_count: int
    published_indicator_count: int
    confidence_distribution: ConfidenceDistribution
    ttp_count: int


class TTPDetail(BaseModel):
    matrix: str
    technique_id: str
    confidence: int | None
    status: str


class FrameworkDetail(BaseModel):
    slug: str
    name: str
    family: str
    status: str
    upstream_repo: str | None
    notes: str | None
    first_seen: str | None
    indicator_count: int
    published_indicator_count: int
    confidence_distribution: ConfidenceDistribution
    ttps: list[TTPDetail]


async def _confidence_dist(db: AsyncSession, framework_id: int) -> ConfidenceDistribution:
    result = await db.execute(
        select(Indicator.confidence)
        .where(Indicator.framework_id == framework_id, Indicator.status == "published")
    )
    scores = [r[0] for r in result.fetchall() if r[0] is not None]
    return ConfidenceDistribution(
        high=sum(1 for s in scores if s >= 75),
        medium=sum(1 for s in scores if 50 <= s < 75),
        low=sum(1 for s in scores if s < 50),
    )


@router.get("/frameworks", response_model=list[FrameworkSummary])
async def list_frameworks(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Framework).order_by(Framework.name))
    frameworks = result.scalars().all()

    out = []
    for fw in frameworks:
        total_q = await db.execute(select(func.count()).where(Indicator.framework_id == fw.id))
        pub_q = await db.execute(
            select(func.count()).where(Indicator.framework_id == fw.id, Indicator.status == "published")
        )
        ttp_q = await db.execute(select(func.count()).where(TTPMapping.framework_id == fw.id))
        dist = await _confidence_dist(db, fw.id)
        out.append(FrameworkSummary(
            slug=fw.slug,
            name=fw.name,
            family=fw.family,
            status=fw.status,
            upstream_repo=fw.upstream_repo,
            indicator_count=total_q.scalar() or 0,
            published_indicator_count=pub_q.scalar() or 0,
            confidence_distribution=dist,
            ttp_count=ttp_q.scalar() or 0,
        ))
    return out


@router.get("/frameworks/{slug}", response_model=FrameworkDetail)
async def get_framework(slug: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Framework).where(Framework.slug == slug))
    fw = result.scalar_one_or_none()
    if not fw:
        raise HTTPException(status_code=404, detail="Framework not found")

    total_q = await db.execute(select(func.count()).where(Indicator.framework_id == fw.id))
    pub_q = await db.execute(
        select(func.count()).where(Indicator.framework_id == fw.id, Indicator.status == "published")
    )
    ttp_result = await db.execute(select(TTPMapping).where(TTPMapping.framework_id == fw.id))
    ttps = ttp_result.scalars().all()
    dist = await _confidence_dist(db, fw.id)

    return FrameworkDetail(
        slug=fw.slug,
        name=fw.name,
        family=fw.family,
        status=fw.status,
        upstream_repo=fw.upstream_repo,
        notes=fw.notes,
        first_seen=fw.first_seen.isoformat() if fw.first_seen else None,
        indicator_count=total_q.scalar() or 0,
        published_indicator_count=pub_q.scalar() or 0,
        confidence_distribution=dist,
        ttps=[TTPDetail(matrix=t.matrix, technique_id=t.technique_id, confidence=t.confidence, status=t.status) for t in ttps],
    )
