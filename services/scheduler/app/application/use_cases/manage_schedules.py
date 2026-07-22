"""CRUD use cases for schedules."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional, Sequence
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.application.schedule_timing import compute_next_run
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
        target: str,
        schedule_type: str = "cron",
        cron_expression: Optional[str] = None,
        run_at: Optional[datetime] = None,
        interval_value: Optional[int] = None,
        interval_unit: Optional[str] = None,
        enabled: bool = True,
        created_by: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> Schedule:
        try:
            expression, next_run_at, meta, computed_enabled = compute_next_run(
                schedule_type=schedule_type,
                run_at=run_at,
                interval_value=interval_value,
                interval_unit=interval_unit,  # type: ignore[arg-type]
                cron_expression=cron_expression,
                metadata=metadata,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        row = ScheduleModel(
            id=uuid4(),
            name=name,
            cron_expression=expression,
            target=target,
            enabled=enabled and computed_enabled,
            next_run_at=next_run_at,
            created_by=created_by,
            meta=meta,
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
            if enabled and row.next_run_at is None:
                row.next_run_at = datetime.now(timezone.utc)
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
