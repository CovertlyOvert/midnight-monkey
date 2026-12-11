"""FastAPI dependency functions."""

from collections.abc import AsyncGenerator

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.api.auth import ApiKey, require_api_key, require_scope
from midnight_monkey.database import AsyncSessionLocal


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def authenticated_key(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> ApiKey:
    return await require_api_key(request, db)


async def feed_read_key(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> ApiKey:
    return await require_scope("feed:read")(request, db)


async def admin_key(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> ApiKey:
    return await require_scope("admin")(request, db)
