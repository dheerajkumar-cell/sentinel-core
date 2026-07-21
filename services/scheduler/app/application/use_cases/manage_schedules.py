"""CRUD use cases for schedules."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional, Sequence
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.schedule import Schedule
from app.infrastructure.persistence.models import ScheduleModel


def _to_entity(row: ScheduleModel) -> Schedule:
    return Schedule(
        id=row.id,
        name=row.name,
        cron_expression=row.cron_expression,
        target=row.target,
        enabled=row.enabled,
        next_run_at=row.next_run_at,
        last_run_at=row.last_run_at,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
        metadata=dict(row.meta or {}),
    )


class ManageSchedules:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        name: str,
        cron_expression: str,
        target: str,
        enabled: bool = True,
        created_by: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> Schedule:
        now = datetime.now(timezone.utc)
        row = ScheduleModel(
            id=uuid4(),
            name=name,
            cron_expression=cron_expression,
            target=target,
            enabled=enabled,
            next_run_at=now + timedelta(hours=24),  # simple placeholder
            created_by=created_by,
            meta=metadata or {},
        )
        self._session.add(row)
        await self._session.flush()
        await self._session.refresh(row)
        return _to_entity(row)

    async def list(self, *, limit: int = 50, offset: int = 0) -> Sequence[Schedule]:
        stmt = (
            select(ScheduleModel)
            .order_by(ScheduleModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        result = await self._session.execute(stmt)
        return [_to_entity(r) for r in result.scalars().all()]

    async def get(self, schedule_id: UUID) -> Schedule:
        row = await self._session.get(ScheduleModel, schedule_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
        return _to_entity(row)

    async def update(
        self,
        schedule_id: UUID,
        *,
        name: Optional[str] = None,
        cron_expression: Optional[str] = None,
        target: Optional[str] = None,
        enabled: Optional[bool] = None,
        metadata: Optional[dict] = None,
    ) -> Schedule:
        row = await self._session.get(ScheduleModel, schedule_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
        if name is not None:
            row.name = name
        if cron_expression is not None:
            row.cron_expression = cron_expression
        if target is not None:
            row.target = target
        if enabled is not None:
            row.enabled = enabled
        if metadata is not None:
            row.meta = metadata
        await self._session.flush()
        await self._session.refresh(row)
        return _to_entity(row)

    async def delete(self, schedule_id: UUID) -> None:
        row = await self._session.get(ScheduleModel, schedule_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
        await self._session.delete(row)
