"""Gather target intelligence use case."""

from __future__ import annotations

from typing import Optional
from uuid import UUID

from app.application.services.orchestrator import IntelligenceOrchestrator
from app.domain.entities.profile import (
    IntelligenceJob,
    IntelligenceProfile,
    JobStatus,
    TargetInput,
    TargetKind,
)
from app.domain.repositories.intelligence_repository import IntelligenceRepository
from app.domain.services.target_normalize import normalize_target_input
from app.infrastructure.cache.redis_cache import IntelligenceCache
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class GatherIntelligence:
    def __init__(
        self,
        repo: IntelligenceRepository,
        orchestrator: IntelligenceOrchestrator,
        cache: IntelligenceCache,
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
    ) -> IntelligenceJob:
        normalized = normalize_target_input(
            TargetInput(value=value, kind=kind, organization_name=organization_name)
        )
        if normalized.kind != kind or normalized.value != value.strip():
            logger.info(
                "target_normalized",
                from_kind=kind.value,
                to_kind=normalized.kind.value,
                value=normalized.value,
            )
        if use_cache:
            cached = await self._cache.get(normalized.kind.value, normalized.value)
            if cached:
                job = await self._repo.create_job(
                    target_value=normalized.value,
                    target_kind=normalized.kind,
                    organization_name=normalized.organization_name,
                    created_by=created_by,
                )
                profile = IntelligenceProfile.from_storage_dict(
                    {**cached, "metadata": {**(cached.get("metadata") or {}), "cache_hit": True}}
                )
                return await self._repo.save_profile(
                    job.id, profile, status=JobStatus.COMPLETED.value
                )

        return await self._repo.create_job(
            target_value=normalized.value,
            target_kind=normalized.kind,
            organization_name=normalized.organization_name,
            created_by=created_by,
        )

    async def run_job(self, job_id: UUID) -> IntelligenceJob:
        job = await self._repo.get_job(job_id)
        if job is None:
            raise ValueError("job not found")
        await self._repo.mark_running(job_id)
        job = await self._repo.get_job(job_id)
        assert job is not None
        org_name = getattr(job, "organization_name", None)
        target = normalize_target_input(
            TargetInput(
                value=job.target_value,
                kind=job.target_kind,
                organization_name=org_name,
            )
        )
        try:
            profile = await self._orchestrator.gather(target, job_id=job_id)
            status = JobStatus.COMPLETED.value
            if not any(
                [
                    profile.whois,
                    profile.dns,
                    profile.certificates,
                    profile.asn,
                    profile.cloud,
                ]
            ):
                status = JobStatus.PARTIAL.value
                # Surface why — organization names without a resolvable domain yield empty passive intel
                if not profile.metadata.get("partial_reason"):
                    profile.metadata = {
                        **profile.metadata,
                        "partial_reason": (
                            "No WHOIS/DNS/CT/ASN/cloud data collected. "
                            "For domains use kind=domain; organization kind needs known domains."
                        ),
                    }
            # Reflect terminal status on scan_metadata when present
            if profile.enriched.get("scan_metadata"):
                profile.enriched["scan_metadata"]["scan_status"] = status
                profile.enriched["metadata"] = profile.metadata
                # keep storage dict in sync
                profile.enriched["confidence_score"] = profile.confidence_score
            saved = await self._repo.save_profile(job_id, profile, status=status)
            await self._cache.set(
                target.kind.value,
                target.value,
                profile.to_storage_dict(),
            )
            return saved
        except Exception as exc:
            logger.warning("gather_failed", job_id=str(job_id), error=str(exc))
            empty = IntelligenceProfile(
                target={"value": job.target_value, "kind": job.target_kind.value}
            )
            return await self._repo.save_profile(
                job_id,
                empty,
                status=JobStatus.FAILED.value,
                error_message=str(exc),
            )
