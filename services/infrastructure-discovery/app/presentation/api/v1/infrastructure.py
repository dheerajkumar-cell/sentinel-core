"""Infrastructure Discovery HTTP + WebSocket API."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.services.orchestrator import InfrastructureOrchestrator
from app.application.services.screenshot_store import resolve_screenshot_file
from app.application.use_cases.run_infrastructure_scan import RunInfrastructureScan
from app.core.config import get_settings
from app.domain.entities.infrastructure import TargetKind
from app.domain.schemas.infrastructure import InfrastructureIntelligenceObject
from app.infrastructure.cache.redis_cache import InfrastructureCache
from app.infrastructure.persistence.repositories import SqlAlchemyInfrastructureRepository
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.infrastructure import (
    AssetDetailResponse,
    JobListResponse,
    JobResponse,
    PortsResponse,
    ScanRequest,
    TechnologiesResponse,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/infrastructure", tags=["infrastructure-discovery"])


def _job_response(job) -> JobResponse:
    result = None
    if job.result:
        try:
            result = InfrastructureIntelligenceObject.model_validate(job.result)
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


def _use_case(session: AsyncSession) -> RunInfrastructureScan:
    settings = get_settings()
    return RunInfrastructureScan(
        SqlAlchemyInfrastructureRepository(session),
        InfrastructureOrchestrator(settings),
        InfrastructureCache(settings),
    )


@router.post("/scan", response_model=JobResponse, status_code=201)
async def start_scan(
    body: ScanRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("infrastructure:write"))],
) -> JobResponse:
    """Discover infrastructure on Live/External assets. Does NOT vulnerability-scan."""
    uc = _use_case(session)
    job = await uc.enqueue(
        value=body.value,
        kind=TargetKind(body.kind),
        organization_name=body.organization_name,
        created_by=user.sub,
        classification_result=body.classification_result,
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
        worker = getattr(request.app.state, "infrastructure_worker", None)
        if worker is not None:
            await worker.enqueue(job.id)
    return _job_response(job)


@router.get("/jobs", response_model=JobListResponse)
async def list_jobs(
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("infrastructure:read"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> JobListResponse:
    jobs = await _use_case(session)._repo.list_jobs(limit=limit, offset=offset)
    items = [_job_response(j) for j in jobs]
    return JobListResponse(items=items, count=len(items))


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("infrastructure:read"))],
) -> JobResponse:
    job = await _use_case(session)._repo.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    return _job_response(job)


@router.get("/jobs/{job_id}/report", response_model=InfrastructureIntelligenceObject)
@router.get("/jobs/{job_id}/result", response_model=InfrastructureIntelligenceObject)
async def get_report(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("infrastructure:read"))],
) -> InfrastructureIntelligenceObject:
    job = await _use_case(session)._repo.get_job(job_id)
    if job is None or not job.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return InfrastructureIntelligenceObject.model_validate(job.result)


@router.get("/jobs/{job_id}/assets/{asset_id}", response_model=AssetDetailResponse)
async def get_asset_details(
    job_id: UUID,
    asset_id: str,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("infrastructure:read"))],
) -> AssetDetailResponse:
    job = await _use_case(session)._repo.get_job(job_id)
    if job is None or not job.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    obj = InfrastructureIntelligenceObject.model_validate(job.result)
    for asset in obj.assets:
        if asset.asset_id == asset_id or asset.hostname == asset_id:
            return AssetDetailResponse(job_id=job_id, asset=asset)
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")


@router.get("/jobs/{job_id}/screenshot")
async def get_job_screenshot(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("infrastructure:read"))],
    path: str = Query(..., min_length=1, max_length=1024),
) -> FileResponse:
    """Serve a gowitness image that belongs to this job's stored result."""
    job = await _use_case(session)._repo.get_job(job_id)
    if job is None or not job.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    settings = get_settings()
    file_path = resolve_screenshot_file(
        Path(settings.screenshot_dir), job.result, path
    )
    if file_path is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Screenshot not found"
        )
    media = "image/jpeg"
    suffix = file_path.suffix.lower()
    if suffix == ".png":
        media = "image/png"
    elif suffix == ".webp":
        media = "image/webp"
    return FileResponse(file_path, media_type=media, filename=file_path.name)


@router.get("/jobs/{job_id}/ports", response_model=PortsResponse)
async def get_open_ports(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("infrastructure:read"))],
) -> PortsResponse:
    job = await _use_case(session)._repo.get_job(job_id)
    if job is None or not job.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    obj = InfrastructureIntelligenceObject.model_validate(job.result)
    ports: list[dict[str, Any]] = []
    for asset in obj.assets:
        for p in asset.ports:
            if p.state == "open":
                ports.append(
                    {
                        "hostname": asset.hostname,
                        "asset_id": asset.asset_id,
                        **p.model_dump(mode="json"),
                    }
                )
    return PortsResponse(job_id=job_id, ports=ports, count=len(ports))


@router.get("/jobs/{job_id}/technologies", response_model=TechnologiesResponse)
async def get_technologies(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    _: Annotated[TokenPayload, Depends(require_permissions("infrastructure:read"))],
) -> TechnologiesResponse:
    job = await _use_case(session)._repo.get_job(job_id)
    if job is None or not job.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    obj = InfrastructureIntelligenceObject.model_validate(job.result)
    techs: list[dict[str, Any]] = []
    for asset in obj.assets:
        for t in asset.technologies:
            techs.append(
                {
                    "hostname": asset.hostname,
                    "asset_id": asset.asset_id,
                    **t.model_dump(mode="json"),
                }
            )
    return TechnologiesResponse(job_id=job_id, technologies=techs, count=len(techs))


@router.websocket("/ws/jobs/{job_id}")
async def job_progress_ws(websocket: WebSocket, job_id: UUID) -> None:
    """Live scan progress events (dev-friendly; auth optional for local WS)."""
    await websocket.accept()
    worker = getattr(websocket.app.state, "infrastructure_worker", None)
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def _listener(jid: UUID, event: dict[str, Any]) -> None:
        if jid == job_id:
            await queue.put(event)

    if worker is not None:
        worker.add_listener(_listener)
    try:
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=15.0)
                await websocket.send_text(json.dumps(event))
                if event.get("event") in {"completed", "failed"}:
                    break
            except asyncio.TimeoutError:
                await websocket.send_text(json.dumps({"event": "ping"}))
    except WebSocketDisconnect:
        pass
    finally:
        if worker is not None:
            worker.remove_listener(_listener)
