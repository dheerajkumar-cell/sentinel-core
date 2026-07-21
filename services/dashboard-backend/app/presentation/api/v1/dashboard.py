"""Dashboard HTTP API."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.use_cases.get_dashboard import GetDashboard
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.dashboard import (
    ActivityResponse,
    FindingsBreakdownResponse,
    OverviewResponse,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview", response_model=OverviewResponse)
async def overview(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("dashboard:read"))],
) -> OverviewResponse:
    data = await GetDashboard(session).overview()
    return OverviewResponse(**data)


@router.get("/findings/breakdown", response_model=FindingsBreakdownResponse)
async def findings_breakdown(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("findings:read"))],
) -> FindingsBreakdownResponse:
    data = await GetDashboard(session).findings_breakdown()
    return FindingsBreakdownResponse(**data)


@router.get("/activity", response_model=ActivityResponse)
async def activity(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("dashboard:read"))],
    limit: int = Query(20, ge=1, le=100),
) -> ActivityResponse:
    items = await GetDashboard(session).activity(limit=limit)
    return ActivityResponse(items=items, count=len(items))
