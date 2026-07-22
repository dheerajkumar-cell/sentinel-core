"""Target Intelligence HTTP API."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.services.orchestrator import IntelligenceOrchestrator
from app.application.use_cases.gather_intelligence import GatherIntelligence
from app.core.config import get_settings
from app.domain.entities.profile import TargetKind
from app.infrastructure.cache.redis_cache import IntelligenceCache
from app.infrastructure.http.client import HttpClient
from app.infrastructure.persistence.repositories import SqlAlchemyIntelligenceRepository
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.intelligence import (
    GatherRequest,
    JobListResponse,
    JobResponse,
    ProfileResponse,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload

router = APIRouter(prefix="/intelligence", tags=["target-intelligence"])


def _profile_response(profile) -> ProfileResponse | None:
    if profile is None:
        return None
    data = profile.to_storage_dict() if hasattr(profile, "to_storage_dict") else None
    if not data:
        data = {
            "target": profile.target,
            "organization": profile.organization,
            "whois": profile.whois,
            "asn": profile.asn,
            "dns": profile.dns,
            "certificates": profile.certificates,
            "cloud": profile.cloud,
            "related_domains": profile.related_domains,
            "metadata": profile.metadata,
            "confidence_score": profile.confidence_score,
        }
    return ProfileResponse.model_validate(data)


def _job_response(job) -> JobResponse:
    return JobResponse(
        id=job.id,
        target_value=job.target_value,
        target_kind=job.target_kind.value,
        status=job.status.value,
        profile=_profile_response(job.profile),
        error_message=job.error_message,
        created_by=job.created_by,
        created_at=job.created_at,
        updated_at=job.updated_at,
        completed_at=job.completed_at,
    )


def _use_case(request: Request, session: AsyncSession) -> GatherIntelligence:
    settings = get_settings()
    http: HttpClient = request.app.state.http_client
    return GatherIntelligence(
        SqlAlchemyIntelligenceRepository(session),
        IntelligenceOrchestrator(settings, http),
        IntelligenceCache(settings),
    )


@router.post("/gather", response_model=JobResponse, status_code=201)
async def gather_intelligence(
    body: GatherRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("intelligence:write"))],
) -> JobResponse:
    """Gather WHOIS/ASN/CT/DNS/cloud/org intelligence. Does NOT scan or fingerprint ports."""
    uc = _use_case(request, session)
    kind = TargetKind(body.kind)
    job = await uc.enqueue(
        value=body.value,
        kind=kind,
        organization_name=body.organization_name,
        created_by=user.sub,
        use_cache=body.use_cache,
    )
    if body.sync and job.status.value == "queued":
        job = await uc.run_job(job.id)
        await session.commit()
        return _job_response(job)

    # Commit before handing off to the background worker so it can see the row
    await session.commit()
    if not body.sync and job.status.value == "queued":
        worker = getattr(request.app.state, "gather_worker", None)
        if worker is not None:
            await worker.enqueue(job.id)
    return _job_response(job)


@router.get("/jobs", response_model=JobListResponse)
async def list_jobs(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("intelligence:read"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> JobListResponse:
    repo = SqlAlchemyIntelligenceRepository(session)
    items = await repo.list_jobs(limit=limit, offset=offset)
    return JobListResponse(items=[_job_response(i) for i in items], count=len(items))


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("intelligence:read"))],
) -> JobResponse:
    repo = SqlAlchemyIntelligenceRepository(session)
    job = await repo.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    return _job_response(job)


@router.get("/jobs/{job_id}/profile", response_model=ProfileResponse)
async def get_profile(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("intelligence:read"))],
) -> ProfileResponse:
    repo = SqlAlchemyIntelligenceRepository(session)
    job = await repo.get_job(job_id)
    if job is None or job.profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found")
    return _profile_response(job.profile)  # type: ignore[return-value]
