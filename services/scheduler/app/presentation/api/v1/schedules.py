"""Schedules HTTP API."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.use_cases.manage_schedules import ManageSchedules
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.schedules import (
    ScheduleCreateRequest,
    ScheduleListResponse,
    ScheduleResponse,
    ScheduleUpdateRequest,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload

router = APIRouter(prefix="/schedules", tags=["schedules"])


@router.post("", response_model=ScheduleResponse, status_code=201)
async def create_schedule(
    body: ScheduleCreateRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("schedules:write"))],
) -> ScheduleResponse:
    sched = await ManageSchedules(session).create(
        name=body.name,
        target=body.target,
        schedule_type=body.schedule_type,
        cron_expression=body.cron_expression,
        run_at=body.run_at,
        interval_value=body.interval_value,
        interval_unit=body.interval_unit,
        enabled=body.enabled,
        created_by=user.sub,
        metadata=body.metadata,
    )
    return ScheduleResponse.model_validate(sched, from_attributes=True)


@router.get("", response_model=ScheduleListResponse)
async def list_schedules(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("schedules:read"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> ScheduleListResponse:
    items = await ManageSchedules(session).list(limit=limit, offset=offset)
    responses = [ScheduleResponse.model_validate(i, from_attributes=True) for i in items]
    return ScheduleListResponse(items=responses, count=len(responses))


@router.get("/{schedule_id}", response_model=ScheduleResponse)
async def get_schedule(
    schedule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("schedules:read"))],
) -> ScheduleResponse:
    sched = await ManageSchedules(session).get(schedule_id)
    return ScheduleResponse.model_validate(sched, from_attributes=True)


@router.patch("/{schedule_id}", response_model=ScheduleResponse)
async def update_schedule(
    schedule_id: UUID,
    body: ScheduleUpdateRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("schedules:write"))],
) -> ScheduleResponse:
    sched = await ManageSchedules(session).update(
        schedule_id,
        name=body.name,
        cron_expression=body.cron_expression,
        target=body.target,
        enabled=body.enabled,
        metadata=body.metadata,
    )
    return ScheduleResponse.model_validate(sched, from_attributes=True)


@router.delete("/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(
    schedule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("schedules:write"))],
) -> None:
    await ManageSchedules(session).delete(schedule_id)
