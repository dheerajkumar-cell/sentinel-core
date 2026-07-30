"""Redis cache for classification results."""

from __future__ import annotations

import json
from typing import Any, Optional

from app.core.config import Settings
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import get_redis

logger = get_logger(__name__)


class ClassificationCache:
    def __init__(self, settings: Settings) -> None:
        self._ttl = settings.cache_ttl_seconds
        self._prefix = "ac:v1"

    def _key(self, kind: str, value: str) -> str:
        return f"{self._prefix}:{kind}:{value.lower()}"

    async def get(self, kind: str, value: str) -> Optional[dict[str, Any]]:
        try:
            redis = get_redis()
            raw = await redis.get(self._key(kind, value))
            if not raw:
                return None
            return json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            logger.debug("classification_cache_get_failed", error=str(exc))
            return None

    async def set(self, kind: str, value: str, payload: dict[str, Any]) -> None:
        try:
            redis = get_redis()
            await redis.set(
                self._key(kind, value),
                json.dumps(payload),
                ex=self._ttl,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("classification_cache_set_failed", error=str(exc))
