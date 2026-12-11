"""Public website routes — no raw indicator values exposed."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.api.deps import get_db
from midnight_monkey.models.db import Framework, Indicator, TTPMapping

router = APIRouter(tags=["site"])
templates = Jinja2Templates(directory="site/templates")


@router.get("/", response_class=HTMLResponse)
async def home(request: Request, db: AsyncSession = Depends(get_db)):
    fw_count = await db.execute(select(func.count()).select_from(Framework))
    ind_count = await db.execute(
        select(func.count()).where(Indicator.status == "published")
    )
    return templates.TemplateResponse(
        request=request,
        name="site/index.html",
        context={
            "framework_count": fw_count.scalar() or 0,
            "published_indicator_count": ind_count.scalar() or 0,
        },
    )


@router.get("/frameworks", response_class=HTMLResponse)
async def frameworks_list(request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Framework).order_by(Framework.family, Framework.name)
    )
    frameworks = result.scalars().all()

    fw_data = []
    for fw in frameworks:
        pub_q = await db.execute(
            select(func.count()).where(Indicator.framework_id == fw.id, Indicator.status == "published")
        )
        fw_data.append({"fw": fw, "published_count": pub_q.scalar() or 0})

    return templates.TemplateResponse(
        request=request,
        name="frameworks/list.html",
        context={"frameworks": fw_data},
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
