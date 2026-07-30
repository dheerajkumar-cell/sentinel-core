"""Run asset classification use case."""

from __future__ import annotations

from typing import Any, Optional
from uuid import UUID

from app.application.services.orchestrator import ClassificationOrchestrator
from app.domain.entities.classification import ClassificationJob, JobStatus, TargetKind
from app.domain.repositories.classification_repository import ClassificationRepository
from app.domain.schemas.classification import AssetClassificationObject
from app.infrastructure.cache.redis_cache import ClassificationCache
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class RunClassification:
    def __init__(
        self,
        repo: ClassificationRepository,
        orchestrator: ClassificationOrchestrator,
        cache: ClassificationCache,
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
        discovery_result: dict[str, Any],
        intelligence_profile: Optional[dict[str, Any]] = None,
        use_cache: bool = False,
    ) -> ClassificationJob:
        payload = {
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
                obj = AssetClassificationObject.model_validate(cached)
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

    async def run_job(self, job_id: UUID) -> ClassificationJob:
        job = await self._repo.get_job(job_id)
        if job is None:
            raise ValueError("job not found")
        await self._repo.mark_running(job_id)
        payload = job.input_payload or {}
        discovery = payload.get("discovery_result") or {}
        intelligence = payload.get("intelligence_profile")
        try:
            if not discovery:
                raise ValueError("discovery_result is required for classification")
            await self._repo.update_progress(job_id, 0.4)
            result = await self._orchestrator.classify(
                discovery_result=discovery,
                intelligence_profile=intelligence
                if isinstance(intelligence, dict)
                else None,
            )
            await self._repo.update_progress(job_id, 0.9)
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
            logger.warning("classification_failed", job_id=str(job_id), error=str(exc))
            empty = AssetClassificationObject(
                target={"value": job.target_value, "kind": job.target_kind.value},
                pipeline_status={
                    "stage": "asset_classification",
                    "status": "failed",
                    "next_stage": "asset_scan_report",
                    "message": str(exc)[:300],
                },
            )
            return await self._repo.save_result(
                job_id,
                empty,
                status=JobStatus.FAILED.value,
                error_message=str(exc),
            )
