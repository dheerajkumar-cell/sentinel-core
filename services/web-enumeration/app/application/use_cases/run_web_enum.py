"""RunWebEnum use case."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional, Sequence
from uuid import UUID

from app.application.services.orchestrator import WebEnumOrchestrator
from app.domain.entities.web_enum import JobStatus, WebEnumJob
from app.infrastructure.persistence.repositories import SqlAlchemyWebEnumRepository
from app.infrastructure.plugins.helpers import normalize_host
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressCb = Callable[[dict[str, Any]], Awaitable[None]]


class RunWebEnum:
    def __init__(
        self,
        repo: SqlAlchemyWebEnumRepository,
        orchestrator: WebEnumOrchestrator,
    ) -> None:
        self._repo = repo
        self._orchestrator = orchestrator

    async def enqueue(
        self,
        *,
        target_value: str,
        hosts: Sequence[str],
        created_by: Optional[str],
        discovery_job_id: Optional[str] = None,
        sync: bool = False,
        on_progress: Optional[ProgressCb] = None,
    ) -> WebEnumJob:
        cleaned = []
        seen: set[str] = set()
        for h in hosts:
            n = normalize_host(h)
            if n and n not in seen:
                seen.add(n)
                cleaned.append(n)
        if not cleaned:
            # Fall back to target itself if it looks like a host
            n = normalize_host(target_value)
            if n:
                cleaned = [n]
        if not cleaned:
            raise ValueError("No valid hosts to enumerate")

        job = await self._repo.create_job(
            target_value=target_value.strip(),
            hosts=cleaned,
            created_by=created_by,
            discovery_job_id=discovery_job_id,
        )
        if sync:
            return await self.run_job(job.id, on_progress=on_progress)
        return job

    async def run_job(
        self,
        job_id: UUID,
        on_progress: Optional[ProgressCb] = None,
    ) -> WebEnumJob:
        job = await self._repo.get_job(job_id)
        if job is None:
            raise ValueError(f"Job not found: {job_id}")

        await self._repo.update_job(job_id, status=JobStatus.RUNNING, progress=0.05)

        async def _progress(event: dict[str, Any]) -> None:
            prog = event.get("progress")
            if isinstance(prog, (int, float)):
                await self._repo.update_job(job_id, progress=float(prog))
            if on_progress:
                await on_progress(event)

        try:
            result = await self._orchestrator.run(
                target=job.target_value,
                hosts=job.hosts,
                on_progress=_progress,
            )
            status = JobStatus.COMPLETED
            if not result.live_urls and result.plugins_failed:
                status = JobStatus.PARTIAL
            updated = await self._repo.update_job(
                job_id,
                status=status,
                progress=1.0,
                result=result.model_dump(mode="json"),
                completed=True,
            )
            return updated or job
        except Exception as exc:
            logger.warning("web_enum_job_failed", job_id=str(job_id), error=str(exc))
            updated = await self._repo.update_job(
                job_id,
                status=JobStatus.FAILED,
                error_message=str(exc)[:1000],
                completed=True,
            )
            return updated or job
