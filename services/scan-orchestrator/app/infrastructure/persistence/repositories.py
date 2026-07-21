"""SQLAlchemy scan repository implementation."""

from __future__ import annotations

from typing import Optional, Sequence
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.scan_job import ScanJob, ScanStage, ScanStatus
from app.domain.repositories.scan_repository import ScanRepository
from app.infrastructure.persistence.models import ScanJobModel


def _to_entity(row: ScanJobModel) -> ScanJob:
    return ScanJob(
        id=row.id,
        tenant_id=row.tenant_id,
        name=row.name,
        target=row.target,
        status=ScanStatus(row.status),
        current_stage=ScanStage(row.current_stage) if row.current_stage else None,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
        started_at=row.started_at,
        completed_at=row.completed_at,
        error_message=row.error_message,
        metadata=dict(row.meta or {}),
    )


class SqlAlchemyScanRepository(ScanRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(self, job: ScanJob) -> ScanJob:
        row = ScanJobModel(
            id=job.id,
            tenant_id=job.tenant_id,
            name=job.name,
            target=job.target,
            status=job.status.value,
            current_stage=job.current_stage.value if job.current_stage else None,
            created_by=job.created_by,
            error_message=job.error_message,
            meta=job.metadata,
            started_at=job.started_at,
            completed_at=job.completed_at,
        )
        self._session.add(row)
        await self._session.flush()
        await self._session.refresh(row)
        return _to_entity(row)

    async def get(self, scan_id: UUID) -> Optional[ScanJob]:
        row = await self._session.get(ScanJobModel, scan_id)
        return _to_entity(row) if row else None

    async def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> Sequence[ScanJob]:
        stmt = select(ScanJobModel).order_by(ScanJobModel.created_at.desc()).limit(limit).offset(offset)
        if status:
            stmt = stmt.where(ScanJobModel.status == status)
        result = await self._session.execute(stmt)
        return [_to_entity(r) for r in result.scalars().all()]

    async def update(self, job: ScanJob) -> ScanJob:
        row = await self._session.get(ScanJobModel, job.id)
        if row is None:
            raise ValueError(f"Scan job {job.id} not found")
        row.status = job.status.value
        row.current_stage = job.current_stage.value if job.current_stage else None
        row.error_message = job.error_message
        row.meta = job.metadata
        row.started_at = job.started_at
        row.completed_at = job.completed_at
        await self._session.flush()
        await self._session.refresh(row)
        return _to_entity(row)
