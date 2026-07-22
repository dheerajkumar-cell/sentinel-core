"""Run asset discovery use case."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional
from uuid import UUID

from app.application.services.orchestrator import DiscoveryOrchestrator
from app.domain.entities.discovery import (
    DiscoveryJob,
    DiscoveryTarget,
    JobStatus,
    TargetKind,
)
from app.domain.repositories.discovery_repository import DiscoveryRepository
from app.domain.schemas.discovery import AssetDiscoveryObject
from app.infrastructure.cache.redis_cache import DiscoveryCache
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


class RunDiscovery:
    def __init__(
        self,
        repo: DiscoveryRepository,
        orchestrator: DiscoveryOrchestrator,
        cache: DiscoveryCache,
    ) -> None:
        self._repo = repo
        self._orchestrator = orchestrator
        self._cache = cache

    async def enqueue(
        self,
        *,
        value: str,
        kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
        use_cache: bool = True,
    ) -> DiscoveryJob:
        if use_cache:
            cached = await self._cache.get(kind.value, value)
            if cached:
                job = await self._repo.create_job(
                    target_value=value,
                    target_kind=kind,
                    organization_name=organization_name,
                    created_by=created_by,
                )
                obj = AssetDiscoveryObject.model_validate(cached)
                return await self._repo.save_result(
                    job.id, obj, status=JobStatus.COMPLETED.value
                )
        return await self._repo.create_job(
            target_value=value,
            target_kind=kind,
            organization_name=organization_name,
            created_by=created_by,
        )

    async def run_job(
        self,
        job_id: UUID,
        *,
        on_progress: Optional[ProgressCallback] = None,
    ) -> DiscoveryJob:
        job = await self._repo.get_job(job_id)
        if job is None:
            raise ValueError("job not found")
        await self._repo.mark_running(job_id)
        job = await self._repo.get_job(job_id)
        assert job is not None
        target = DiscoveryTarget(
            value=job.target_value,
            kind=job.target_kind,
            organization_name=job.organization_name,
        )

        plugin_done = {"n": 0}
        total_plugins = 15

        async def _progress(event: dict[str, Any]) -> None:
            # Do not flush the shared DB session from concurrent plugin callbacks —
            # that races asyncpg ("Session is already flushing").
            if event.get("event") == "plugin_complete":
                plugin_done["n"] += 1
            if on_progress:
                maybe = on_progress(
                    {
                        **event,
                        "progress": min(0.95, plugin_done["n"] / max(total_plugins, 1)),
                    }
                )
                if hasattr(maybe, "__await__"):
                    await maybe  # type: ignore[misc]

        try:
            result = await self._orchestrator.discover(
                target, job_id=job_id, on_progress=_progress
            )
            await self._repo.update_progress(job_id, 0.95)
            status = result.scan_metadata.scan_status or JobStatus.COMPLETED.value
            if status not in {
                JobStatus.COMPLETED.value,
                JobStatus.PARTIAL.value,
                JobStatus.FAILED.value,
            }:
                status = JobStatus.COMPLETED.value
            saved = await self._repo.save_result(job_id, result, status=status)
            await self._cache.set(
                job.target_kind.value, job.target_value, result.model_dump(mode="json")
            )
            return saved
        except Exception as exc:
            logger.warning("discovery_failed", job_id=str(job_id), error=str(exc))
            empty = AssetDiscoveryObject(
                target={"value": job.target_value, "kind": job.target_kind.value},
                pipeline_status={
                    "stage": "asset_discovery",
                    "status": "failed",
                    "next_stage": "asset_intelligence",
                    "message": str(exc)[:300],
                },
            )
            try:
                return await self._repo.save_result(
                    job_id,
                    empty,
                    status=JobStatus.FAILED.value,
                    error_message=str(exc),
                )
            except Exception as save_exc:
                logger.warning(
                    "discovery_save_failed",
                    job_id=str(job_id),
                    error=str(save_exc),
                )
                raise
