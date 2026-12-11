"""Tests for API key auth: generation, validation, rate limiting."""

import pytest
from midnight_monkey.api.auth import generate_api_key, _hash_key, _verify_key


def test_generate_api_key_format():
    full_key, prefix_8, key_hash = generate_api_key()
    assert full_key.startswith("aif_")
    assert len(prefix_8) == 8
    assert len(key_hash) == 64  # sha256 hex
    # Key hash should not be the plaintext key
    assert key_hash != full_key


def test_verify_key_correct():
    full_key, prefix_8, key_hash = generate_api_key()
    assert _verify_key(full_key, key_hash)


def test_verify_key_wrong():
    full_key, prefix_8, key_hash = generate_api_key()
    assert not _verify_key("wrong_key", key_hash)


def test_different_keys_different_hashes():
    _, _, hash1 = generate_api_key()
    _, _, hash2 = generate_api_key()
    assert hash1 != hash2


@pytest.mark.asyncio
async def test_missing_key_returns_401(client):
    resp = await client.get("/feeds/stix/latest.json")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_invalid_key_returns_401(client):
    resp = await client.get(
        "/feeds/stix/latest.json",
        headers={"Authorization": "Bearer aif_badkey_invalidkey123"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_public_routes_no_auth(client):
    """Public site routes should not require authentication."""
    for path in ("/", "/frameworks", "/access"):
        resp = await client.get(path)
        assert resp.status_code in (200, 404), f"{path} returned {resp.status_code}"
