"""Async classification worker queue."""

from __future__ import annotations

import asyncio
from uuid import UUID

from app.application.services.orchestrator import ClassificationOrchestrator
from app.application.use_cases.run_classification import RunClassification
from app.core.config import Settings
from app.infrastructure.cache.redis_cache import ClassificationCache
from app.infrastructure.persistence.repositories import SqlAlchemyClassificationRepository
from sentinel_common.database import get_session_factory
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class ClassificationWorker:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._queue: asyncio.Queue[UUID] = asyncio.Queue()
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()

    def start(self) -> None:
        n = max(1, self._settings.worker_concurrency)
        for i in range(n):
            self._tasks.append(
                asyncio.create_task(self._loop(), name=f"ac-classify-{i}")
            )
        logger.info("classification_worker_started", workers=n)

    async def stop(self) -> None:
        self._stop.set()
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        logger.info("classification_worker_stopped")

    async def enqueue(self, job_id: UUID) -> None:
        await self._queue.put(job_id)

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
                            repo = SqlAlchemyClassificationRepository(session)
                            if await repo.get_job(job_id) is None:
                                await asyncio.sleep(0.25 * (attempt + 1))
                                continue
                            uc = RunClassification(
                                repo,
                                ClassificationOrchestrator(self._settings),
                                ClassificationCache(self._settings),
                            )
                            await uc.run_job(job_id)
                            await session.commit()
                        last_exc = None
                        break
                    except Exception as exc:
                        last_exc = exc
                        await asyncio.sleep(0.25 * (attempt + 1))
                if last_exc is not None:
                    raise last_exc
            except Exception as exc:
                logger.warning(
                    "classification_worker_job_failed",
                    job_id=str(job_id),
                    error=str(exc),
                )
