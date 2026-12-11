"""Public key-request and email-verify endpoints.

Flow:
  1. POST /api/keys/request  — submit email + scope; we store a hashed token
                                and (TODO: Phase 2) send it by email.
                                Response is always identical regardless of whether
                                the email is already registered — no enumeration.
  2. GET  /api/keys/verify/{token} — single-use, 15-minute TTL; issues the key,
                                     shows full_key exactly once, marks token claimed.

Phase 1: the verification link is logged to stdout instead of emailed.
         Wire up an email provider (SES / SendGrid) in Phase 2 and
         replace _send_verification_email().
"""

import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from midnight_monkey.api.auth import (
    DEFAULT_SCOPE,
    KEY_REQUEST_TTL_MINUTES,
    SCOPES,
    check_ip_key_request_limit,
    generate_api_key,
    generate_verification_token,
    hash_email,
)
from midnight_monkey.api.deps import get_db
from midnight_monkey.models.db import ApiKey, KeyRequest

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/keys", tags=["keys"])

# Scopes a community requester may ask for — admin is never self-served
REQUESTABLE_SCOPES = {"feed:read", "taxii:read"}

_GENERIC_RESPONSE = {
    "detail": "If that email is eligible, you will receive a verification link shortly."
}


class KeyRequestBody(BaseModel):
    email: EmailStr
    scope: str = DEFAULT_SCOPE
    name: str = "community"  # label for the key


@router.post("/request", status_code=202, summary="Request a community API key via email")
async def request_key(
    body: KeyRequestBody,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Rate-limited: 5 requests per IP per hour.
    Response is always identical — does not reveal whether the email is registered.
    """
    client_ip = request.client.host if request.client else "unknown"

    # IP rate limit on the form itself
    if not check_ip_key_request_limit(client_ip):
        # Still return the generic message so as not to reveal the limit was hit
        return _GENERIC_RESPONSE

    # Validate requested scope
    if body.scope not in REQUESTABLE_SCOPES:
        return _GENERIC_RESPONSE

    email_hash = hash_email(body.email)
    raw_token, token_hash = generate_verification_token()
    expires_at = datetime.now(UTC) + timedelta(minutes=KEY_REQUEST_TTL_MINUTES)

    db.add(KeyRequest(
        email_hash=email_hash,
        token_hash=token_hash,
        scope_requested=body.scope,
        expires_at=expires_at,
        ip=client_ip,
    ))
    await db.flush()

    _send_verification_email(body.email, raw_token, body.scope, body.name)

    return _GENERIC_RESPONSE


@router.get("/verify/{token}", summary="Claim a pending key via single-use email token")
async def verify_key(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Single-use. Token expires in 15 minutes. Full key is returned exactly once."""
    from midnight_monkey.api.auth import _hash_key
    token_hash = _hash_key(token)

    result = await db.execute(
        select(KeyRequest).where(KeyRequest.token_hash == token_hash)
    )
    key_req = result.scalar_one_or_none()

    _invalid = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Verification link is invalid or has already been used.",
    )

    if key_req is None:
        raise _invalid
    if key_req.claimed_at is not None:
        raise _invalid
    if key_req.expires_at < datetime.now(UTC):
        raise _invalid

    # Issue the key
    full_key, prefix_8, key_hash = generate_api_key()
    api_key = ApiKey(
        name=f"community:{key_req.email_hash[:8]}",
        prefix=prefix_8,
        key_hash=key_hash,
        scopes=[key_req.scope_requested],
        min_confidence_floor=0,
        rate_limit_per_min=120,
    )
    db.add(api_key)

    key_req.claimed_at = datetime.now(UTC)
    await db.flush()

    logger.info("key_issued prefix=%s scope=%s", prefix_8, key_req.scope_requested)

    return {
        "key": full_key,
        "prefix": prefix_8,
        "scope": key_req.scope_requested,
        "rate_limit_per_min": 120,
        "notice": (
            "Save this key — it is shown exactly once. "
            "Pass it as: Authorization: Bearer <key>  or  X-API-Key: <key>"
        ),
    }


def _send_verification_email(email: str, token: str, scope: str, name: str) -> None:
    """Phase 1: log the link. Phase 2: replace with SES / SendGrid call."""
    verify_url = f"https://mm.toormai.com/api/keys/verify/{token}"
    logger.info(
        "KEY_REQUEST email=%s scope=%s verify_url=%s  "
        "[Phase 1: log only — wire up email provider in Phase 2]",
        email, scope, verify_url,
    )
