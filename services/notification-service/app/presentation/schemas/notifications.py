"""Notification API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, Field

from app.domain.entities.notification import NotificationChannel, NotificationStatus


class NotificationCreateRequest(BaseModel):
    channel: NotificationChannel
    recipient: str = Field(..., min_length=1, max_length=512)
    subject: str = Field(..., min_length=1, max_length=512)
    body: str = Field(..., min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class NotificationResponse(BaseModel):
    id: UUID
    channel: NotificationChannel
    recipient: str
    subject: str
    body: str
    status: NotificationStatus
    severity: Optional[str] = "info"
    category: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    sent_at: Optional[datetime] = None
    read_at: Optional[datetime] = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class NotificationListResponse(BaseModel):
    items: list[NotificationResponse]
    count: int
