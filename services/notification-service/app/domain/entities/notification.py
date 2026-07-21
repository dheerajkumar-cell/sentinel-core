"""Notification domain entities."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional
from uuid import UUID


class NotificationChannel(str, Enum):
    EMAIL = "email"
    SLACK = "slack"
    TEAMS = "teams"
    GOOGLE_CHAT = "google_chat"
    WEBHOOK = "webhook"
    SIEM = "siem"


class NotificationStatus(str, Enum):
    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"


@dataclass
class Notification:
    id: UUID
    channel: NotificationChannel
    recipient: str
    subject: str
    body: str
    status: NotificationStatus
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    sent_at: Optional[datetime] = None
    metadata: dict[str, Any] = field(default_factory=dict)
