"""Public website routes — no raw indicator values exposed to anonymous users."""

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.api.deps import get_db
from midnight_monkey.api.masking import mask_value
from midnight_monkey.models.db import Framework, Indicator, RawDocument, TTPMapping

router = APIRouter(tags=["site"])
templates = Jinja2Templates(directory="site/templates")


@router.get("/", response_class=HTMLResponse)
async def home(request: Request, db: AsyncSession = Depends(get_db)):
    fw_count = (await db.execute(select(func.count()).select_from(Framework))).scalar() or 0
    ind_count = (await db.execute(
        select(func.count()).where(Indicator.status == "published")
    )).scalar() or 0

    agentic_count = (await db.execute(
        select(func.count()).where(Framework.family == "agentic_offense")
    )).scalar() or 0
    ai_attack_count = (await db.execute(
        select(func.count()).where(Framework.family == "ai_system_attack")
    )).scalar() or 0

    conf_high = (await db.execute(
        select(func.count()).where(Indicator.status == "published", Indicator.confidence >= 75)
    )).scalar() or 0
    conf_medium = (await db.execute(
        select(func.count()).where(
            Indicator.status == "published",
            Indicator.confidence >= 50,
            Indicator.confidence < 75,
        )
    )).scalar() or 0
    conf_low = (await db.execute(
        select(func.count()).where(Indicator.status == "published", Indicator.confidence < 50)
    )).scalar() or 0

    doc_count = (await db.execute(select(func.count()).select_from(RawDocument))).scalar() or 0

    cutoff_30 = datetime.now(UTC) - timedelta(days=30)
    docs_30d = (await db.execute(
        select(func.count()).where(RawDocument.fetched_at >= cutoff_30)
    )).scalar() or 0

    # Static sparkline heights for visual (real data would need per-day bucketing)
    sparkline_heights = [4, 8, 12, 4, 16, 20, 8, 12, 24, 16, 12, 20, 8, 16, 28, 12, 16, 8, 20, 24, 12, 16, 32, 20, 12, 16, 24, 8, 20, 28]

    # Per-framework coverage rows
    fw_result = await db.execute(select(Framework).order_by(Framework.family, Framework.name))
    all_frameworks = fw_result.scalars().all()

    fw_counts = []
    max_total = 0
    for fw in all_frameworks:
        total = (await db.execute(
            select(func.count()).where(Indicator.framework_id == fw.id, Indicator.status == "published")
        )).scalar() or 0
        high = (await db.execute(
            select(func.count()).where(
                Indicator.framework_id == fw.id, Indicator.status == "published", Indicator.confidence >= 75
            )
        )).scalar() or 0
        medium = (await db.execute(
            select(func.count()).where(
                Indicator.framework_id == fw.id, Indicator.status == "published",
                Indicator.confidence >= 50, Indicator.confidence < 75,
            )
        )).scalar() or 0
        low = (await db.execute(
            select(func.count()).where(
                Indicator.framework_id == fw.id, Indicator.status == "published", Indicator.confidence < 50
            )
        )).scalar() or 0
        fw_counts.append((fw.name, total, high, medium, low))
        if total > max_total:
            max_total = total

    coverage_rows = []
    for name, total, high, medium, low in sorted(fw_counts, key=lambda x: -x[1]):
        pct = round(total / max_total * 100) if max_total > 0 else 0
        coverage_rows.append({"name": name, "total": total, "pct": pct, "high": high, "medium": medium, "low": low})

    # Masked indicator preview (server-side masking — full values never reach browser)
    preview_q = await db.execute(
        select(Indicator)
        .where(Indicator.status == "published")
        .order_by(Indicator.last_seen.desc())
        .limit(10)
    )
    preview_raw = preview_q.scalars().all()
    preview_indicators = []
    for ind in preview_raw:
        ts_str = ind.last_seen.strftime("%H:%M:%S") if ind.last_seen else "--:--:--"
        preview_indicators.append({
            "ts": ts_str,
            "ioc_type": ind.type,
            "masked_value": mask_value(ind.value, ind.type),
            "score": ind.confidence or 0,
        })

    return templates.TemplateResponse(
        request=request,
        name="site/index.html",
        context={
            "framework_count": fw_count,
            "published_indicator_count": ind_count,
            "agentic_count": agentic_count,
            "ai_attack_count": ai_attack_count,
            "conf_high": conf_high,
            "conf_medium": conf_medium,
            "conf_low": conf_low,
            "document_count": doc_count,
            "docs_last_30d": docs_30d,
            "sparkline_heights": sparkline_heights,
            "coverage_rows": coverage_rows,
            "preview_indicators": preview_indicators,
        },
    )


@router.get("/frameworks", response_class=HTMLResponse)
async def frameworks_list(request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Framework).order_by(Framework.family, Framework.name)
    )
    frameworks = result.scalars().all()

    fw_data: list[dict[str, Any]] = []
    for fw in frameworks:
        pub_q = await db.execute(
            select(func.count()).where(Indicator.framework_id == fw.id, Indicator.status == "published")
        )
        published = pub_q.scalar() or 0

        high_q = await db.execute(
            select(func.count()).where(
                Indicator.framework_id == fw.id, Indicator.status == "published", Indicator.confidence >= 75
            )
        )
        med_q = await db.execute(
            select(func.count()).where(
                Indicator.framework_id == fw.id, Indicator.status == "published",
                Indicator.confidence >= 50, Indicator.confidence < 75
            )
        )
        low_q = await db.execute(
            select(func.count()).where(
                Indicator.framework_id == fw.id, Indicator.status == "published", Indicator.confidence < 50
            )
        )
        fw_data.append({
            "fw": fw,
            "published_count": published,
            "conf_high": high_q.scalar() or 0,
            "conf_medium": med_q.scalar() or 0,
            "conf_low": low_q.scalar() or 0,
        })

    total_indicators = sum(d["published_count"] for d in fw_data)

    return templates.TemplateResponse(
        request=request,
        name="frameworks/list.html",
        context={"frameworks": fw_data, "total_indicators": total_indicators},
    )


@router.get("/frameworks/{slug}", response_class=HTMLResponse)
async def framework_detail(slug: str, request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Framework).where(Framework.slug == slug))
    fw = result.scalar_one_or_none()
    if not fw:
        raise HTTPException(status_code=404, detail="Framework not found")

    pub_q = await db.execute(
        select(func.count()).where(Indicator.framework_id == fw.id, Indicator.status == "published")
    )
    total_q = await db.execute(select(func.count()).where(Indicator.framework_id == fw.id))

    scores_q = await db.execute(
        select(Indicator.confidence).where(
            Indicator.framework_id == fw.id, Indicator.status == "published"
        )
    )
    scores = [r[0] for r in scores_q.fetchall() if r[0] is not None]
    conf_dist = {
        "high": sum(1 for s in scores if s >= 75),
        "medium": sum(1 for s in scores if 50 <= s < 75),
        "low": sum(1 for s in scores if s < 50),
    }

    ttp_q = await db.execute(
        select(TTPMapping)
        .where(TTPMapping.framework_id == fw.id, TTPMapping.status == "published")
        .order_by(TTPMapping.matrix, TTPMapping.technique_id)
    )
    ttps = ttp_q.scalars().all()

    return templates.TemplateResponse(
        request=request,
        name="frameworks/detail.html",
        context={
            "fw": fw,
            "published_count": pub_q.scalar() or 0,
            "total_count": total_q.scalar() or 0,
            "conf_dist": conf_dist,
            "ttps": ttps,
        },
    )


@router.get("/access", response_class=HTMLResponse)
async def request_access(request: Request):
    return templates.TemplateResponse(request=request, name="site/access.html")


@router.get("/api/preview/indicators", response_class=JSONResponse)
async def preview_indicators(request: Request, db: AsyncSession = Depends(get_db)):
    """Public preview: returns masked indicator values for the landing page.

    Full values are NEVER sent to anonymous browsers — masking happens server-side.
    Authenticated API consumers must use /api/feeds/* endpoints instead.
    """
    result = await db.execute(
        select(Indicator)
        .where(Indicator.status == "published")
        .order_by(Indicator.confidence.desc(), Indicator.last_seen.desc())
        .limit(20)
    )
    indicators = result.scalars().all()

    return JSONResponse([
        {
            "type": ind.type,
            "value": mask_value(ind.value, ind.type),  # masked — full value never reaches browser
            "confidence": ind.confidence,
            "class": ind.class_,
            "framework_id": ind.framework_id,
        }
        for ind in indicators
    ])
