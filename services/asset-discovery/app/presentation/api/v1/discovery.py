"""Asset Discovery HTTP + WebSocket API."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.services.orchestrator import DiscoveryOrchestrator
from app.application.use_cases.run_discovery import RunDiscovery
from app.core.config import get_settings
from app.domain.entities.discovery import TargetKind
from app.domain.schemas.discovery import AssetDiscoveryObject
from app.infrastructure.cache.redis_cache import DiscoveryCache
from app.infrastructure.http.client import HttpClient
from app.infrastructure.persistence.repositories import SqlAlchemyDiscoveryRepository
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.discovery import (
    DeleteJobRequest,
    DiscoverRequest,
    JobListResponse,
    JobResponse,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/discovery", tags=["asset-discovery"])


def _job_response(job) -> JobResponse:
    result = None
    if job.result:
        try:
            result = AssetDiscoveryObject.model_validate(job.result)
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


def _use_case(request: Request, session: AsyncSession) -> RunDiscovery:
    settings = get_settings()
    http: HttpClient = request.app.state.http_client
    return RunDiscovery(
        SqlAlchemyDiscoveryRepository(session),
        DiscoveryOrchestrator(settings, http),
        DiscoveryCache(settings),
    )


@router.post("/scan", response_model=JobResponse, status_code=201)
async def start_discovery(
    body: DiscoverRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("discovery:write"))],
) -> JobResponse:
    """Discover internet-facing assets. Does NOT vuln-scan, fingerprint, WHOIS, or risk-score."""
    uc = _use_case(request, session)
    job = await uc.enqueue(
        value=body.value,
        kind=TargetKind(body.kind),
        organization_name=body.organization_name,
        created_by=user.sub,
        use_cache=body.use_cache,
    )
    if body.sync and job.status.value == "queued":
        job = await uc.run_job(job.id)
        await session.commit()
        return _job_response(job)

    await session.commit()
    if not body.sync and job.status.value == "queued":
        worker = getattr(request.app.state, "discovery_worker", None)
        if worker is not None:
            await worker.enqueue(job.id)
    return _job_response(job)


@router.get("/jobs", response_model=JobListResponse)
async def list_jobs(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("discovery:read"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> JobListResponse:
    repo = SqlAlchemyDiscoveryRepository(session)
    items = await repo.list_jobs(limit=limit, offset=offset)
    return JobListResponse(items=[_job_response(i) for i in items], count=len(items))


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("discovery:read"))],
) -> JobResponse:
    repo = SqlAlchemyDiscoveryRepository(session)
    job = await repo.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    return _job_response(job)


@router.get("/jobs/{job_id}/result", response_model=AssetDiscoveryObject)
async def get_result(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("discovery:read"))],
) -> AssetDiscoveryObject:
    repo = SqlAlchemyDiscoveryRepository(session)
    job = await repo.get_job(job_id)
    if job is None or not job.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Result not found")
    return AssetDiscoveryObject.model_validate(job.result)


async def _verify_password(request: Request, password: str, bearer: str) -> None:
    settings = get_settings()
    http: HttpClient = request.app.state.http_client
    url = f"{settings.auth_service_url.rstrip('/')}/api/v1/auth/verify-password"
    try:
        status_code, _ = await http.post_json(
            url,
            json={"password": password},
            headers={"Authorization": f"Bearer {bearer}", "Accept": "application/json"},
        )
    except Exception as exc:
        logger.warning("password_verify_request_failed", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to verify password with auth service",
        ) from exc
    if status_code == 403:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Incorrect password")
    if status_code == 401:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    if status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Password verification failed",
        )


@router.delete("/jobs/{job_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_job(
    job_id: UUID,
    body: DeleteJobRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("discovery:write"))],
) -> None:
    """Delete a discovery scan. Requires the caller's account password."""
    auth_header = request.headers.get("Authorization") or ""
    bearer = auth_header.removeprefix("Bearer ").strip()
    if not bearer:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
    await _verify_password(request, body.password, bearer)

    repo = SqlAlchemyDiscoveryRepository(session)
    deleted = await repo.delete_job(job_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    logger.info("discovery_job_deleted", job_id=str(job_id), by=user.sub)


@router.websocket("/ws/jobs/{job_id}")
async def job_progress_ws(websocket: WebSocket, job_id: UUID) -> None:
    """Stream discovery progress events for a job (no auth in WS path for local/dev;
    production should terminate TLS and authenticate at the gateway)."""
    await websocket.accept()
    worker = getattr(websocket.app.state, "discovery_worker", None)
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def _listener(jid: UUID, event: dict[str, Any]) -> None:
        if jid == job_id:
            await queue.put(event)

    if worker is not None:
        worker.add_listener(_listener)

    try:
        await websocket.send_json({"event": "subscribed", "job_id": str(job_id)})
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=15.0)
                await websocket.send_text(json.dumps(event, default=str))
                if event.get("event") in {"completed", "failed"}:
                    break
            except asyncio.TimeoutError:
                await websocket.send_json({"event": "ping"})
    except WebSocketDisconnect:
        pass
    finally:
        if worker is not None:
            worker.remove_listener(_listener)
