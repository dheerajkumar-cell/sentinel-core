"""Async discovery worker queue."""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Optional
from uuid import UUID

from app.application.services.orchestrator import DiscoveryOrchestrator
from app.application.use_cases.run_discovery import RunDiscovery
from app.core.config import Settings
from app.infrastructure.cache.redis_cache import DiscoveryCache
from app.infrastructure.http.client import HttpClient
from app.infrastructure.persistence.repositories import SqlAlchemyDiscoveryRepository
from sentinel_common.database import get_session_factory
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressListener = Callable[[UUID, dict[str, Any]], Any]


class DiscoveryWorker:
    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http
        self._queue: asyncio.Queue[UUID] = asyncio.Queue()
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()
        self._listeners: list[ProgressListener] = []

    def add_listener(self, listener: ProgressListener) -> None:
        self._listeners.append(listener)

    def remove_listener(self, listener: ProgressListener) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def start(self) -> None:
        n = max(1, self._settings.worker_concurrency)
        for i in range(n):
            self._tasks.append(asyncio.create_task(self._loop(), name=f"ad-discover-{i}"))
        logger.info("discovery_worker_started", workers=n)

    async def stop(self) -> None:
        self._stop.set()
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        logger.info("discovery_worker_stopped")

    async def enqueue(self, job_id: UUID) -> None:
        await self._queue.put(job_id)

    async def _notify(self, job_id: UUID, event: dict[str, Any]) -> None:
        for listener in list(self._listeners):
            try:
                maybe = listener(job_id, event)
                if asyncio.iscoroutine(maybe):
                    await maybe
            except Exception as exc:
                logger.warning("progress_listener_failed", error=str(exc))

    async def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                job_id = await asyncio.wait_for(self._queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            try:
                last_exc: Exception | None = None
                for attempt in range(5):
                    try:
                        factory = get_session_factory()
                        async with factory() as session:
                            repo = SqlAlchemyDiscoveryRepository(session)
                            if await repo.get_job(job_id) is None:
                                await asyncio.sleep(0.25 * (attempt + 1))
                                continue

                            async def _on_progress(event: dict[str, Any]) -> None:
                                await self._notify(job_id, event)

                            uc = RunDiscovery(
                                repo,
                                DiscoveryOrchestrator(self._settings, self._http),
                                DiscoveryCache(self._settings),
                            )
                            await uc.run_job(job_id, on_progress=_on_progress)
                            await session.commit()
                        last_exc = None
                        break
                    except Exception as exc:
                        last_exc = exc
                        await asyncio.sleep(0.25 * (attempt + 1))
                if last_exc is not None:
                    raise last_exc
            except Exception as exc:
                logger.warning("discovery_worker_job_failed", job_id=str(job_id), error=str(exc))
                await self._notify(job_id, {"event": "failed", "error": str(exc)})
