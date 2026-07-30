"""Run infrastructure discovery use case."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional, Union
from uuid import UUID

from app.application.services.orchestrator import InfrastructureOrchestrator
from app.domain.entities.infrastructure import InfrastructureJob, JobStatus, TargetKind
from app.domain.repositories.infrastructure_repository import InfrastructureRepository
from app.domain.schemas.infrastructure import InfrastructureIntelligenceObject
from app.infrastructure.cache.redis_cache import InfrastructureCache
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressCallback = Callable[[dict[str, Any]], Union[Awaitable[None], None]]


class RunInfrastructureScan:
    def __init__(
        self,
        repo: InfrastructureRepository,
        orchestrator: InfrastructureOrchestrator,
        cache: InfrastructureCache,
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
        classification_result: dict[str, Any],
        discovery_result: Optional[dict[str, Any]] = None,
        intelligence_profile: Optional[dict[str, Any]] = None,
        use_cache: bool = False,
    ) -> InfrastructureJob:
        payload = {
            "classification_result": classification_result,
            "discovery_result": discovery_result,
            "intelligence_profile": intelligence_profile,
        }
        if use_cache:
            cached = await self._cache.get(kind.value, value)
            if cached:
                job = await self._repo.create_job(
                    target_value=value,
                    target_kind=kind,
                    organization_name=organization_name,
                    created_by=created_by,
                    input_payload=payload,
                )
                obj = InfrastructureIntelligenceObject.model_validate(cached)
                return await self._repo.save_result(
                    job.id, obj, status=JobStatus.COMPLETED.value
                )
        return await self._repo.create_job(
            target_value=value,
            target_kind=kind,
            organization_name=organization_name,
            created_by=created_by,
            input_payload=payload,
        )

    async def run_job(
        self,
        job_id: UUID,
        *,
        on_progress: Optional[ProgressCallback] = None,
    ) -> InfrastructureJob:
        job = await self._repo.get_job(job_id)
        if job is None:
            raise ValueError("job not found")
        await self._repo.mark_running(job_id)
        payload = job.input_payload or {}
        classification = payload.get("classification_result") or {}
        try:
            if not classification:
                raise ValueError("classification_result is required")

            async def _progress(event: dict[str, Any]) -> None:
                if "progress" in event:
                    await self._repo.update_progress(job_id, float(event["progress"]))
                if on_progress:
                    maybe = on_progress(event)
                    if hasattr(maybe, "__await__"):
                        await maybe  # type: ignore[misc]

            result = await self._orchestrator.scan(
                classification_result=classification,
                discovery_result=payload.get("discovery_result"),
                intelligence_profile=payload.get("intelligence_profile"),
                target={"value": job.target_value, "kind": job.target_kind.value},
                on_progress=_progress,
            )
            saved = await self._repo.save_result(
                job_id, result, status=JobStatus.COMPLETED.value
            )
            await self._cache.set(
                job.target_kind.value,
                job.target_value,
                result.model_dump(mode="json"),
            )
            return saved
        except Exception as exc:
            logger.warning("infrastructure_scan_failed", job_id=str(job_id), error=str(exc))
            empty = InfrastructureIntelligenceObject(
                target={"value": job.target_value, "kind": job.target_kind.value},
                pipeline_status={
                    "stage": "infrastructure_discovery",
                    "status": "failed",
                    "next_stage": "vulnerability_intelligence",
                    "message": str(exc)[:300],
                },
            )
            return await self._repo.save_result(
                job_id,
                empty,
                status=JobStatus.FAILED.value,
                error_message=str(exc),
            )
