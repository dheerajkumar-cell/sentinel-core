"""Send / manage notifications — in-app + stub delivery."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional, Sequence
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.notification import (
    Notification,
    NotificationChannel,
    NotificationSeverity,
    NotificationStatus,
)
from app.infrastructure.persistence.models import NotificationModel
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


def _to_entity(row: NotificationModel) -> Notification:
    return Notification(
        id=row.id,
        channel=NotificationChannel(row.channel),
        recipient=row.recipient,
        subject=row.subject,
        body=row.body,
        status=NotificationStatus(row.status),
        severity=NotificationSeverity(row.severity) if row.severity else NotificationSeverity.INFO,
        category=row.category,
        created_by=row.created_by,
        created_at=row.created_at,
        sent_at=row.sent_at,
        read_at=row.read_at,
        metadata=dict(row.meta or {}),
    )


class SendNotification:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def send(
        self,
        *,
        channel: NotificationChannel,
        recipient: str,
        subject: str,
        body: str,
        created_by: Optional[str] = None,
        metadata: Optional[dict] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
    ) -> Notification:
        meta = dict(metadata or {})
        if channel != NotificationChannel.IN_APP:
            meta["delivery"] = "stub"
        now = datetime.now(timezone.utc)
        row = NotificationModel(
            id=uuid4(),
            channel=channel.value,
            recipient=recipient,
            subject=subject,
            body=body,
            status=NotificationStatus.SENT.value,
            severity=severity or NotificationSeverity.INFO.value,
            category=category,
            created_by=created_by,
            meta=meta,
            sent_at=now,
        )
        self._session.add(row)
        await self._session.flush()
        await self._session.refresh(row)
        logger.info(
            "notification_sent",
            notification_id=str(row.id),
            channel=channel.value,
            severity=severity or "info",
        )
        return _to_entity(row)

    async def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        channel: Optional[str] = None,
        category: Optional[str] = None,
        unread_only: bool = False,
    ) -> Sequence[Notification]:
        stmt = select(NotificationModel).order_by(
            NotificationModel.created_at.desc()
        )
        if channel:
            stmt = stmt.where(NotificationModel.channel == channel)
        if category:
            stmt = stmt.where(NotificationModel.category == category)
        if unread_only:
            stmt = stmt.where(NotificationModel.read_at.is_(None))
        stmt = stmt.limit(limit).offset(offset)
        result = await self._session.execute(stmt)
        return [_to_entity(r) for r in result.scalars().all()]

    async def get(self, notification_id: UUID) -> Notification:
        row = await self._session.get(NotificationModel, notification_id)
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Notification not found",
            )
        return _to_entity(row)

    async def unread_count(self, channel: str = "in_app") -> int:
        """Count unread in-app notifications."""
        stmt = (
            select(func.count(NotificationModel.id))
            .where(NotificationModel.channel == channel)
            .where(NotificationModel.read_at.is_(None))
        )
        result = await self._session.execute(stmt)
        return result.scalar() or 0

    async def mark_read(self, notification_id: UUID) -> Notification:
        """Mark a single notification as read."""
        row = await self._session.get(NotificationModel, notification_id)
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Notification not found",
            )
        if row.read_at is None:
            row.read_at = datetime.now(timezone.utc)
            await self._session.flush()
            await self._session.refresh(row)
        return _to_entity(row)

    async def mark_all_read(self, channel: str = "in_app") -> int:
        """Mark all unread in-app notifications as read. Returns count updated."""
        now = datetime.now(timezone.utc)
        stmt = (
            select(NotificationModel)
            .where(NotificationModel.channel == channel)
            .where(NotificationModel.read_at.is_(None))
        )
        result = await self._session.execute(stmt)
        rows = result.scalars().all()
        count = 0
        for row in rows:
            row.read_at = now
            count += 1
        if count:
            await self._session.flush()
        return count
