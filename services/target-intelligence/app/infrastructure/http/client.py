"""Shared async HTTP client with timeout, retry, and soft rate limiting."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.core.config import Settings
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self._per_minute = max(1, per_minute)
        self._timestamps: list[float] = []
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            cutoff = now - 60.0
            self._timestamps = [t for t in self._timestamps if t >= cutoff]
            if len(self._timestamps) >= self._per_minute:
                sleep_for = 60.0 - (now - self._timestamps[0]) + 0.05
                if sleep_for > 0:
                    await asyncio.sleep(sleep_for)
            self._timestamps.append(time.monotonic())


class HttpClient:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._limiter = RateLimiter(settings.rate_limit_per_minute)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.http_timeout_seconds),
            follow_redirects=True,
            headers={"User-Agent": "SentinelCore-TargetIntelligence/1.0"},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get_json(
        self,
        url: str,
        *,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        auth: Optional[tuple[str, str]] = None,
    ) -> Any:
        await self._limiter.acquire()

        @retry(
            reraise=True,
            stop=stop_after_attempt(self._settings.http_max_retries + 1),
            wait=wait_exponential(multiplier=0.4, min=0.4, max=4),
            retry=retry_if_exception_type((httpx.TimeoutException, httpx.NetworkError)),
        )
        async def _do() -> Any:
            res = await self._client.get(url, params=params, headers=headers, auth=auth)
            if res.status_code >= 500:
                res.raise_for_status()
            if res.status_code >= 400:
                logger.info(
                    "http_client_non_success",
                    url=url,
                    status=res.status_code,
                )
                return None
            ctype = res.headers.get("content-type", "")
            if "json" in ctype or res.text.strip().startswith(("{", "[")):
                return res.json()
            return res.text

        try:
            return await _do()
        except Exception as exc:
            logger.warning("http_client_failed", url=url, error=str(exc))
            return None
