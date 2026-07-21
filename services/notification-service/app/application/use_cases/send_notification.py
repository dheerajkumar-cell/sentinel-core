"""Send / manage notifications — stub delivery only."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional, Sequence
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.notification import (
    Notification,
    NotificationChannel,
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
        created_by=row.created_by,
        created_at=row.created_at,
        sent_at=row.sent_at,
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
    ) -> Notification:
        meta = dict(metadata or {})
        meta["delivery"] = "stub"
        now = datetime.now(timezone.utc)
        row = NotificationModel(
            id=uuid4(),
            channel=channel.value,
            recipient=recipient,
            subject=subject,
            body=body,
            status=NotificationStatus.SENT.value,
            created_by=created_by,
            meta=meta,
            sent_at=now,
        )
        self._session.add(row)
        await self._session.flush()
        await self._session.refresh(row)
        logger.info(
            "notification_sent_stub",
            notification_id=str(row.id),
            channel=channel.value,
        )
        return _to_entity(row)

    async def list(self, *, limit: int = 50, offset: int = 0) -> Sequence[Notification]:
        stmt = (
            select(NotificationModel)
            .order_by(NotificationModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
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
