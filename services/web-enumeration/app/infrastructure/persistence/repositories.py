"""Repository for web enumeration jobs."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional, Sequence
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.web_enum import JobStatus, WebEnumJob
from app.infrastructure.persistence.models import WebEnumJobModel


def _to_entity(m: WebEnumJobModel) -> WebEnumJob:
    return WebEnumJob(
        id=m.id,
        target_value=m.target_value,
        hosts=list(m.hosts or []),
        status=JobStatus(m.status),
        progress=m.progress or 0.0,
        result=dict(m.result or {}),
        error_message=m.error_message,
        created_by=m.created_by,
        discovery_job_id=m.discovery_job_id,
        created_at=m.created_at,
        updated_at=m.updated_at,
        completed_at=m.completed_at,
    )


class SqlAlchemyWebEnumRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_job(
        self,
        *,
        target_value: str,
        hosts: Sequence[str],
        created_by: Optional[str],
        discovery_job_id: Optional[str] = None,
    ) -> WebEnumJob:
        model = WebEnumJobModel(
            id=uuid4(),
            target_value=target_value,
            hosts=list(hosts),
            status=JobStatus.QUEUED.value,
            progress=0.0,
            result={},
            created_by=created_by,
            discovery_job_id=discovery_job_id,
        )
        self._session.add(model)
        await self._session.flush()
        await self._session.refresh(model)
        return _to_entity(model)

    async def get_job(self, job_id: UUID) -> Optional[WebEnumJob]:
        result = await self._session.execute(
            select(WebEnumJobModel).where(WebEnumJobModel.id == job_id)
        )
        model = result.scalar_one_or_none()
        return _to_entity(model) if model else None

    async def list_jobs(self, *, limit: int = 50) -> list[WebEnumJob]:
        result = await self._session.execute(
            select(WebEnumJobModel)
            .order_by(WebEnumJobModel.created_at.desc())
            .limit(limit)
        )
        return [_to_entity(m) for m in result.scalars().all()]

    async def update_job(
        self,
        job_id: UUID,
        *,
        status: Optional[JobStatus] = None,
        progress: Optional[float] = None,
        result: Optional[dict[str, Any]] = None,
        error_message: Optional[str] = None,
        completed: bool = False,
    ) -> Optional[WebEnumJob]:
        db = await self._session.execute(
            select(WebEnumJobModel).where(WebEnumJobModel.id == job_id)
        )
        model = db.scalar_one_or_none()
        if model is None:
            return None
        if status is not None:
            model.status = status.value
        if progress is not None:
            model.progress = progress
        if result is not None:
            model.result = result
        if error_message is not None:
            model.error_message = error_message
        if completed:
            model.completed_at = datetime.now(timezone.utc)
        model.updated_at = datetime.now(timezone.utc)
        await self._session.flush()
        await self._session.refresh(model)
        return _to_entity(model)
