"""API key authentication middleware and helpers."""

import hashlib
import hmac
import secrets
from collections import defaultdict
from datetime import UTC, datetime
from threading import Lock

from fastapi import HTTPException, Request, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.models.db import ApiKey, ApiKeyUsage

# --- Key generation -----------------------------------------------------------

KEY_PREFIX = "aif_"
_bearer = HTTPBearer(auto_error=False)
_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def generate_api_key() -> tuple[str, str, str]:
    """Return (full_key, prefix_8, sha256_hash).

    full_key is shown exactly once; prefix_8 goes in the DB for display/logs.
    """
    random_part = secrets.token_urlsafe(32)
    prefix_8 = random_part[:8]
    full_key = f"{KEY_PREFIX}{prefix_8}_{random_part[8:]}"
    key_hash = _hash_key(full_key)
    return full_key, prefix_8, key_hash


def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _verify_key(provided: str, stored_hash: str) -> bool:
    return hmac.compare_digest(_hash_key(provided), stored_hash)


# --- In-process rate limiter (Phase 1; replace with Redis in Phase 2) ---------

_rate_buckets: dict[str, dict] = defaultdict(lambda: {"tokens": 0.0, "last_refill": datetime.now(UTC)})
_rate_lock = Lock()


def _check_rate_limit(prefix: str, limit_per_min: int) -> bool:
    """Token bucket. Returns True if allowed."""
    now = datetime.now(UTC)
    with _rate_lock:
        bucket = _rate_buckets[prefix]
        elapsed = (now - bucket["last_refill"]).total_seconds()
        # Refill
        refill = elapsed * (limit_per_min / 60.0)
        bucket["tokens"] = min(limit_per_min, bucket["tokens"] + refill)
        bucket["last_refill"] = now
        if bucket["tokens"] >= 1.0:
            bucket["tokens"] -= 1.0
            return True
        return False


# --- Auth dependency ----------------------------------------------------------

SCOPES = {
    "feed:read": "Read STIX/CSV/JSON feeds",
    "taxii:read": "Access TAXII 2.1 collections",
    "admin": "Admin actions (key management, review queue)",
    "subscribe": "Manage webhook/Slack/email subscriptions",
}


async def _extract_raw_key(request: Request) -> str | None:
    """Try Authorization: Bearer <key> then X-API-Key header."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    x_key = request.headers.get("X-API-Key", "")
    if x_key:
        return x_key.strip()
    return None


async def require_api_key(request: Request, db: AsyncSession) -> ApiKey:
    """Validate the API key; raise 401 on any failure (identical responses)."""
    raw_key = await _extract_raw_key(request)
    _deny = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing API key",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not raw_key:
        raise _deny

    # Extract prefix (aif_<prefix8>_...)
    try:
        _, after = raw_key.split("_", 1)
        prefix_8 = after[:8]
    except (ValueError, IndexError):
        raise _deny

    result = await db.execute(select(ApiKey).where(ApiKey.prefix == prefix_8))
    api_key = result.scalar_one_or_none()

    if api_key is None:
        raise _deny
    if api_key.revoked_at is not None:
        raise _deny
    if api_key.expires_at and api_key.expires_at < datetime.now(UTC):
        raise _deny
    if not _verify_key(raw_key, api_key.key_hash):
        raise _deny

    if not _check_rate_limit(prefix_8, api_key.rate_limit_per_min):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    # Log usage (best-effort; don't fail the request if this errors)
    try:
        client_ip = request.client.host if request.client else None
        db.add(ApiKeyUsage(
            key_id=api_key.id,
            path=str(request.url.path),
            status=200,
            ip=client_ip,
        ))
        await db.execute(
            update(ApiKey).where(ApiKey.id == api_key.id).values(last_used_at=datetime.now(UTC))
        )
    except Exception:
        pass

    return api_key


def require_scope(scope: str):
    """Dependency factory: check that the authenticated key has a required scope."""
    async def _inner(request: Request, db: AsyncSession) -> ApiKey:
        api_key = await require_api_key(request, db)
        if scope not in api_key.scopes and "admin" not in api_key.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Scope '{scope}' required",
            )
        return api_key
    return _inner
