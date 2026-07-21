"""Scan job HTTP API."""

from __future__ import annotations

from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.use_cases.manage_scans import ManageScans
from app.infrastructure.persistence.repositories import SqlAlchemyScanRepository
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.scans import ScanCreateRequest, ScanListResponse, ScanResponse
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload

router = APIRouter(prefix="/scans", tags=["scans"])


def _get_bus(request: Request):
    return getattr(request.app.state, "message_bus", None)


@router.post("", response_model=ScanResponse, status_code=201)
async def create_scan(
    body: ScanCreateRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("scans:write"))],
) -> ScanResponse:
    uc = ManageScans(SqlAlchemyScanRepository(session), message_bus=_get_bus(request))
    job = await uc.create(
        name=body.name,
        target=body.target,
        created_by=user.sub,
        tenant_id=body.tenant_id,
        metadata=body.metadata,
    )
    return ScanResponse.model_validate(job, from_attributes=True)


@router.get("", response_model=ScanListResponse)
async def list_scans(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("scans:read"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    status: Optional[str] = Query(None),
) -> ScanListResponse:
    uc = ManageScans(SqlAlchemyScanRepository(session))
    items = await uc.list(limit=limit, offset=offset, status=status)
    responses = [ScanResponse.model_validate(i, from_attributes=True) for i in items]
    return ScanListResponse(items=responses, count=len(responses))


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("scans:read"))],
) -> ScanResponse:
    uc = ManageScans(SqlAlchemyScanRepository(session))
    job = await uc.get(scan_id)
    return ScanResponse.model_validate(job, from_attributes=True)


@router.post("/{scan_id}/cancel", response_model=ScanResponse)
async def cancel_scan(
    scan_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("scans:cancel"))],
) -> ScanResponse:
    uc = ManageScans(SqlAlchemyScanRepository(session))
    job = await uc.cancel(scan_id)
    return ScanResponse.model_validate(job, from_attributes=True)
