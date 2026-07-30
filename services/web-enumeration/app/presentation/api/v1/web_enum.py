"""Web Enumeration HTTP API."""

from __future__ import annotations

from typing import Annotated, Any, Optional
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.services.orchestrator import WebEnumOrchestrator
from app.application.use_cases.run_web_enum import RunWebEnum
from app.core.config import get_settings
from app.domain.entities.web_enum import WebEnumJob
from app.infrastructure.persistence.repositories import SqlAlchemyWebEnumRepository
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.web_enum import (
    JobListResponse,
    JobResponse,
    WebEnumScanRequest,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/web-enum", tags=["web-enumeration"])


def _job_response(job: WebEnumJob) -> JobResponse:
    return JobResponse(
        id=job.id,
        target_value=job.target_value,
        hosts=job.hosts,
        status=job.status.value,
        progress=job.progress,
        result=job.result or None,
        error_message=job.error_message,
        discovery_job_id=job.discovery_job_id,
        created_by=job.created_by,
        created_at=job.created_at,
        updated_at=job.updated_at,
        completed_at=job.completed_at,
    )


async def _hosts_from_discovery(
    discovery_job_id: str,
    auth_header: Optional[str],
) -> list[str]:
    """Best-effort: pull resolved FQDNs from asset-discovery (does not modify it)."""
    settings = get_settings()
    url = f"{settings.discovery_service_url.rstrip('/')}/api/v1/discovery/jobs/{discovery_job_id}"
    headers = {}
    if auth_header:
        headers["Authorization"] = auth_header
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            res = await client.get(url, headers=headers)
            if res.status_code != 200:
                return []
            body = res.json()
    except Exception as exc:
        logger.warning("discovery_lookup_failed", error=str(exc))
        return []

    result = body.get("result") or {}
    resolved: list[str] = []
    fallback: list[str] = []
    for sub in result.get("subdomains") or []:
        if not isinstance(sub, dict):
            continue
        fqdn = sub.get("fqdn") or sub.get("hostname")
        if not fqdn:
            continue
        if sub.get("status") == "resolved":
            resolved.append(str(fqdn))
        else:
            fallback.append(str(fqdn))
    return resolved or fallback


@router.post("/scan", response_model=JobResponse, status_code=201)
async def start_web_enum(
    body: WebEnumScanRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("webenum:write"))],
) -> JobResponse:
    """Probe live HTTP(S) hosts and discover common paths. Independent of DNS discovery."""
    hosts = list(body.hosts or [])
    if body.discovery_job_id and not hosts:
        auth = request.headers.get("Authorization")
        hosts = await _hosts_from_discovery(body.discovery_job_id, auth)
    if not hosts:
        hosts = [body.value]

    repo = SqlAlchemyWebEnumRepository(session)
    uc = RunWebEnum(repo, WebEnumOrchestrator(get_settings()))
    try:
        job = await uc.enqueue(
            target_value=body.value,
            hosts=hosts,
            created_by=str(user.sub),
            discovery_job_id=body.discovery_job_id,
            sync=body.sync,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if not body.sync:
        worker = getattr(request.app.state, "web_enum_worker", None)
        if worker is not None:
            await worker.enqueue(job.id)

    await session.commit()
    # Reload after commit for sync case
    refreshed = await repo.get_job(job.id)
    return _job_response(refreshed or job)


@router.get("/jobs", response_model=JobListResponse)
async def list_jobs(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("webenum:read"))],
    limit: int = Query(50, ge=1, le=200),
) -> JobListResponse:
    _ = user
    repo = SqlAlchemyWebEnumRepository(session)
    jobs = await repo.list_jobs(limit=limit)
    return JobListResponse(items=[_job_response(j) for j in jobs])


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("webenum:read"))],
) -> JobResponse:
    _ = user
    repo = SqlAlchemyWebEnumRepository(session)
    job = await repo.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    return _job_response(job)


@router.get("/jobs/{job_id}/result")
async def get_job_result(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("webenum:read"))],
) -> dict[str, Any]:
    _ = user
    repo = SqlAlchemyWebEnumRepository(session)
    job = await repo.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    if not job.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Result not ready")
    return job.result
