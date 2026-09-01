"""Notifications HTTP API — includes in-app notification support."""

from __future__ import annotations

from typing import Annotated, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.use_cases.send_notification import SendNotification
from app.presentation.dependencies.db import get_session
from app.presentation.schemas.notifications import (
    NotificationCreateRequest,
    NotificationListResponse,
    NotificationResponse,
)
from sentinel_common.auth.dependencies import require_permissions
from sentinel_common.auth.jwt import TokenPayload

router = APIRouter(prefix="/notifications", tags=["notifications"])


class UnreadCountResponse(BaseModel):
    unread: int


class MarkAllReadResponse(BaseModel):
    marked: int


@router.post("", response_model=NotificationResponse, status_code=201)
async def create_notification(
    body: NotificationCreateRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("notifications:write"))],
) -> NotificationResponse:
    note = await SendNotification(session).send(
        channel=body.channel,
        recipient=body.recipient,
        subject=body.subject,
        body=body.body,
        created_by=user.sub,
        metadata=body.metadata,
    )
    return NotificationResponse.model_validate(note, from_attributes=True)


@router.get("", response_model=NotificationListResponse)
async def list_notifications(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("notifications:read"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    channel: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    unread_only: bool = Query(False),
) -> NotificationListResponse:
    items = await SendNotification(session).list(
        limit=limit,
        offset=offset,
        channel=channel,
        category=category,
        unread_only=unread_only,
    )
    responses = [NotificationResponse.model_validate(i, from_attributes=True) for i in items]
    return NotificationListResponse(items=responses, count=len(responses))


@router.get("/unread-count", response_model=UnreadCountResponse)
async def unread_count(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("notifications:read"))],
) -> UnreadCountResponse:
    count = await SendNotification(session).unread_count()
    return UnreadCountResponse(unread=count)


@router.get("/{notification_id}", response_model=NotificationResponse)
async def get_notification(
    notification_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("notifications:read"))],
) -> NotificationResponse:
    note = await SendNotification(session).get(notification_id)
    return NotificationResponse.model_validate(note, from_attributes=True)


@router.post("/{notification_id}/read", response_model=NotificationResponse)
async def mark_read(
    notification_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("notifications:write"))],
) -> NotificationResponse:
    note = await SendNotification(session).mark_read(notification_id)
    return NotificationResponse.model_validate(note, from_attributes=True)


@router.post("/mark-all-read", response_model=MarkAllReadResponse)
async def mark_all_read(
    session: Annotated[AsyncSession, Depends(get_session)],
    user: Annotated[TokenPayload, Depends(require_permissions("notifications:write"))],
) -> MarkAllReadResponse:
    count = await SendNotification(session).mark_all_read()
    return MarkAllReadResponse(marked=count)
