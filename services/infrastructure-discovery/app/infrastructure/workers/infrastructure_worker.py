"""Async infrastructure scan worker with progress listeners (WebSocket)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from uuid import UUID

from sqlalchemy import select, update

from app.application.services.orchestrator import InfrastructureOrchestrator
from app.application.use_cases.run_infrastructure_scan import RunInfrastructureScan
from app.core.config import Settings
from app.infrastructure.cache.redis_cache import InfrastructureCache
from app.infrastructure.persistence.models import InfrastructureJobModel
from app.infrastructure.persistence.repositories import SqlAlchemyInfrastructureRepository
from sentinel_common.database import get_session_factory
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressListener = Callable[[UUID, dict[str, Any]], Any]


class InfrastructureWorker:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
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
            self._tasks.append(asyncio.create_task(self._loop(), name=f"id-scan-{i}"))
        logger.info("infrastructure_worker_started", workers=n)

    async def stop(self) -> None:
        self._stop.set()
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    async def enqueue(self, job_id: UUID) -> None:
        await self._queue.put(job_id)

    async def reclaim_orphans(self) -> dict[str, int]:
        """Re-enqueue jobs a previous process left queued/running.

        The queue lives in memory, so a restart strands waiting and in-flight
        jobs. Call once at startup. Jobs older than
        ``reclaim_max_age_seconds`` are marked failed instead of re-run.
        """
        counts = {"requeued": 0, "expired": 0}
        if not self._settings.reclaim_on_startup:
            return counts
        cutoff = datetime.now(timezone.utc) - timedelta(
            seconds=self._settings.reclaim_max_age_seconds
        )
        try:
            factory = get_session_factory()
            async with factory() as session:
                rows = (
                    await session.execute(
                        select(
                            InfrastructureJobModel.id,
                            InfrastructureJobModel.created_at,
                        )
                        .where(InfrastructureJobModel.status.in_(("queued", "running")))
                        .order_by(InfrastructureJobModel.created_at.asc())
                    )
                ).all()
                expired = [
                    job_id
                    for job_id, created_at in rows
                    if created_at is not None and created_at < cutoff
                ]
                expired_ids = set(expired)
                fresh = [job_id for job_id, _ in rows if job_id not in expired_ids]
                if expired:
                    await session.execute(
                        update(InfrastructureJobModel)
                        .where(InfrastructureJobModel.id.in_(expired))
                        .values(
                            status="failed",
                            error_message="worker_interrupted",
                            completed_at=datetime.now(timezone.utc),
                        )
                    )
                    await session.commit()
            for job_id in fresh:
                await self._queue.put(job_id)
            counts = {"requeued": len(fresh), "expired": len(expired)}
            if fresh or expired:
                logger.info("infrastructure_orphans_reclaimed", **counts)
        except Exception as exc:  # noqa: BLE001 - never block startup
            logger.warning("infrastructure_reclaim_failed", error=str(exc))
        return counts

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
                last_exc = None
                for attempt in range(5):
                    try:
                        factory = get_session_factory()
                        async with factory() as session:
                            repo = SqlAlchemyInfrastructureRepository(session)
                            if await repo.get_job(job_id) is None:
                                await asyncio.sleep(0.25 * (attempt + 1))
                                continue

                            async def _on_progress(event: dict[str, Any]) -> None:
                                await self._notify(job_id, event)

                            uc = RunInfrastructureScan(
                                repo,
                                InfrastructureOrchestrator(self._settings),
                                InfrastructureCache(self._settings),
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
                await self._notify(job_id, {"event": "completed"})
            except Exception as exc:
                logger.warning(
                    "infrastructure_worker_job_failed",
                    job_id=str(job_id),
                    error=str(exc),
                )
                await self._notify(job_id, {"event": "failed", "error": str(exc)})
