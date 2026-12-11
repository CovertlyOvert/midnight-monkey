"""Admin routes: API key management, review queue decisions."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.api.auth import generate_api_key
from midnight_monkey.api.deps import admin_key, get_db
from midnight_monkey.models.db import ApiKey, Indicator, ReviewQueue, TTPMapping

router = APIRouter(prefix="/admin", tags=["admin"])


# ── API Key management ────────────────────────────────────────────────────────

class CreateKeyRequest(BaseModel):
    name: str
    scopes: list[str] = ["feed:read"]
    min_confidence_floor: int = 0
    rate_limit_per_min: int = 120
    expires_days: int | None = None


class KeyResponse(BaseModel):
    prefix: str
    name: str
    scopes: list[str]
    min_confidence_floor: int
    rate_limit_per_min: int
    created_at: str
    expires_at: str | None
    revoked_at: str | None
    last_used_at: str | None


class NewKeyResponse(KeyResponse):
    full_key: str  # shown exactly once


@router.post("/keys", response_model=NewKeyResponse, summary="Create a new API key")
async def create_key(
    req: CreateKeyRequest,
    db: AsyncSession = Depends(get_db),
    _: ApiKey = Depends(admin_key),
):
    full_key, prefix_8, key_hash = generate_api_key()
    expires_at = None
    if req.expires_days:
        from datetime import timedelta
        expires_at = datetime.now(UTC) + timedelta(days=req.expires_days)

    api_key = ApiKey(
        name=req.name,
        prefix=prefix_8,
        key_hash=key_hash,
        scopes=req.scopes,
        min_confidence_floor=req.min_confidence_floor,
        rate_limit_per_min=req.rate_limit_per_min,
        expires_at=expires_at,
    )
    db.add(api_key)
    await db.flush()

    return NewKeyResponse(
        full_key=full_key,
        prefix=prefix_8,
        name=api_key.name,
        scopes=api_key.scopes,
        min_confidence_floor=api_key.min_confidence_floor,
        rate_limit_per_min=api_key.rate_limit_per_min,
        created_at=api_key.created_at.isoformat(),
        expires_at=api_key.expires_at.isoformat() if api_key.expires_at else None,
        revoked_at=None,
        last_used_at=None,
    )


@router.get("/keys", response_model=list[KeyResponse], summary="List all API keys")
async def list_keys(
    db: AsyncSession = Depends(get_db),
    _: ApiKey = Depends(admin_key),
):
    result = await db.execute(select(ApiKey).order_by(ApiKey.created_at.desc()))
    keys = result.scalars().all()
    return [
        KeyResponse(
            prefix=k.prefix,
            name=k.name,
            scopes=k.scopes,
            min_confidence_floor=k.min_confidence_floor,
            rate_limit_per_min=k.rate_limit_per_min,
            created_at=k.created_at.isoformat(),
            expires_at=k.expires_at.isoformat() if k.expires_at else None,
            revoked_at=k.revoked_at.isoformat() if k.revoked_at else None,
            last_used_at=k.last_used_at.isoformat() if k.last_used_at else None,
        )
        for k in keys
    ]


@router.delete("/keys/{prefix}", summary="Revoke an API key")
async def revoke_key(
    prefix: str,
    db: AsyncSession = Depends(get_db),
    _: ApiKey = Depends(admin_key),
):
    result = await db.execute(select(ApiKey).where(ApiKey.prefix == prefix))
    api_key = result.scalar_one_or_none()
    if not api_key:
        raise HTTPException(status_code=404, detail="Key not found")
    api_key.revoked_at = datetime.now(UTC)
    return {"status": "revoked", "prefix": prefix}


# ── Review queue ──────────────────────────────────────────────────────────────

class QueueItem(BaseModel):
    id: int
    subject_table: str
    subject_id: int
    reason: str | None
    created_at: str


class DecisionRequest(BaseModel):
    decision: str  # approve | reject


@router.get("/queue", response_model=list[QueueItem], summary="Pending review queue")
async def list_queue(
    db: AsyncSession = Depends(get_db),
    _: ApiKey = Depends(admin_key),
):
    result = await db.execute(
        select(ReviewQueue)
        .where(ReviewQueue.decision.is_(None))
        .order_by(ReviewQueue.created_at)
    )
    items = result.scalars().all()
    return [
        QueueItem(
            id=item.id,
            subject_table=item.subject_table,
            subject_id=item.subject_id,
            reason=item.reason,
            created_at=item.created_at.isoformat(),
        )
        for item in items
    ]


@router.post("/queue/{item_id}/decide", summary="Approve or reject a queued item")
async def decide_queue_item(
    item_id: int,
    req: DecisionRequest,
    db: AsyncSession = Depends(get_db),
    caller: ApiKey = Depends(admin_key),
):
    if req.decision not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="decision must be 'approve' or 'reject'")

    result = await db.execute(select(ReviewQueue).where(ReviewQueue.id == item_id))
    item = result.scalar_one_or_none()
    if not item:
        raise HTTPException(status_code=404, detail="Queue item not found")

    item.decision = req.decision
    item.decided_by = caller.name

    # Update the subject's status
    if item.subject_table == "indicators":
        ind_result = await db.execute(select(Indicator).where(Indicator.id == item.subject_id))
        ind = ind_result.scalar_one_or_none()
        if ind:
            ind.status = "published" if req.decision == "approve" else "rejected"
    elif item.subject_table == "ttp_mappings":
        ttp_result = await db.execute(select(TTPMapping).where(TTPMapping.id == item.subject_id))
        ttp = ttp_result.scalar_one_or_none()
        if ttp:
            ttp.status = "published" if req.decision == "approve" else "rejected"

    return {"status": "decided", "item_id": item_id, "decision": req.decision}
