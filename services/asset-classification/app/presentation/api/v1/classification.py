"""Asset Classification HTTP API."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.services.orchestrator import ClassificationOrchestrator
from app.application.use_cases.run_classification import RunClassification
from app.core.config import get_settings
from app.domain.entities.classification import TargetKind
from app.domain.schemas.classification import AssetClassificationObject
from app.infrastructure.cache.redis_cache import ClassificationCache
from app.infrastructure.persistence.repositories import SqlAlchemyClassificationRepository
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.classification import (
    ClassifyRequest,
    JobListResponse,
    JobResponse,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/classification", tags=["asset-classification"])


def _job_response(job) -> JobResponse:
    result = None
    if job.result:
        try:
            result = AssetClassificationObject.model_validate(job.result)
        except Exception:
            result = None
    return JobResponse(
        id=job.id,
        target_value=job.target_value,
        target_kind=job.target_kind.value,
        status=job.status.value,
        progress=job.progress,
        result=result,
        error_message=job.error_message,
        created_by=job.created_by,
        created_at=job.created_at,
        updated_at=job.updated_at,
        completed_at=job.completed_at,
    )


def _use_case(session: AsyncSession) -> RunClassification:
    settings = get_settings()
    return RunClassification(
        SqlAlchemyClassificationRepository(session),
        ClassificationOrchestrator(settings),
        ClassificationCache(settings),
    )


@router.post("/classify", response_model=JobResponse, status_code=201)
async def start_classification(
    body: ClassifyRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("classification:write"))],
) -> JobResponse:
    """Classify discovered assets (passive DNS/IP analysis only — not vuln scanning)."""
    uc = _use_case(session)
    job = await uc.enqueue(
        value=body.value,
        kind=TargetKind(body.kind),
        organization_name=body.organization_name,
        created_by=user.sub,
        discovery_result=body.discovery_result,
        intelligence_profile=body.intelligence_profile,
        use_cache=body.use_cache,
    )
    if body.sync and job.status.value == "queued":
        job = await uc.run_job(job.id)
        await session.commit()
        return _job_response(job)

    await session.commit()
    if not body.sync and job.status.value == "queued":
        worker = getattr(request.app.state, "classification_worker", None)
        if worker is not None:
            await worker.enqueue(job.id)
    return _job_response(job)


@router.get("/jobs", response_model=JobListResponse)
async def list_jobs(
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("classification:read"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> JobListResponse:
    uc = _use_case(session)
    jobs = await uc._repo.list_jobs(limit=limit, offset=offset)
    items = [_job_response(j) for j in jobs]
    return JobListResponse(items=items, count=len(items))


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("classification:read"))],
) -> JobResponse:
    uc = _use_case(session)
    job = await uc._repo.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    return _job_response(job)


@router.get("/jobs/{job_id}/result", response_model=AssetClassificationObject)
async def get_result(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("classification:read"))],
) -> AssetClassificationObject:
    uc = _use_case(session)
    job = await uc._repo.get_job(job_id)
    if job is None or not job.result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Result not found"
        )
    return AssetClassificationObject.model_validate(job.result)
