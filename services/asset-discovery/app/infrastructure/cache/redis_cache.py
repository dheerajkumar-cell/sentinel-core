"""Redis cache for discovery results."""

from __future__ import annotations

import json
from typing import Any, Optional

from app.core.config import Settings
from sentinel_common.redis_client import get_redis


class DiscoveryCache:
    def __init__(self, settings: Settings) -> None:
        self._ttl = settings.cache_ttl_seconds
        self._prefix = "ad:discovery:"

    def _key(self, kind: str, value: str) -> str:
        return f"{self._prefix}{kind}:{value.lower()}"

    async def get(self, kind: str, value: str) -> Optional[dict[str, Any]]:
        redis = get_redis()
        raw = await redis.get(self._key(kind, value))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    async def set(self, kind: str, value: str, payload: dict[str, Any]) -> None:
        redis = get_redis()
        await redis.set(self._key(kind, value), json.dumps(payload), ex=self._ttl)
