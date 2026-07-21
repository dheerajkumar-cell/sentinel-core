"""Async Redis client helpers."""

from __future__ import annotations

from typing import Optional

from redis.asyncio import Redis

from sentinel_common.config import Settings, get_settings

_redis: Optional[Redis] = None


def create_redis_client(redis_url: Optional[str] = None) -> Redis:
    """Create a new Redis asyncio client."""
    settings = get_settings()
    url = redis_url or settings.redis_url
    return Redis.from_url(url, decode_responses=True)


def init_redis(settings: Optional[Settings] = None) -> Redis:
    """Initialize the global Redis client."""
    global _redis
    cfg = settings or get_settings()
    _redis = create_redis_client(cfg.redis_url)
    return _redis


def get_redis() -> Redis:
    """Return the global Redis client, initializing if needed."""
    global _redis
    if _redis is None:
        init_redis()
    assert _redis is not None
    return _redis


async def check_redis(client: Optional[Redis] = None) -> bool:
    """Return True if PING succeeds."""
    redis = client or get_redis()
    try:
        return bool(await redis.ping())
    except Exception:
        return False


async def close_redis() -> None:
    """Close the global Redis client."""
    global _redis
    if _redis is not None:
        await _redis.aclose()
    _redis = None
