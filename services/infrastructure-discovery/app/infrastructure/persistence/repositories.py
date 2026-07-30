"""SQLAlchemy infrastructure repository."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional, Sequence
from uuid import UUID, uuid4

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.domain.entities.infrastructure import InfrastructureJob, JobStatus, TargetKind
from app.domain.repositories.infrastructure_repository import InfrastructureRepository
from app.domain.schemas.infrastructure import InfrastructureIntelligenceObject
from app.infrastructure.persistence.models import (
    InfrastructureAssetModel,
    InfrastructureJobModel,
    InfrastructureTargetModel,
)


def _to_entity(row: InfrastructureJobModel) -> InfrastructureJob:
    target = row.target
    return InfrastructureJob(
        id=row.id,
        target_value=target.value if target else "",
        target_kind=TargetKind(target.kind) if target else TargetKind.DOMAIN,
        status=JobStatus(row.status),
        result=row.result or None,
        input_payload=row.input_payload or None,
        error_message=row.error_message,
        progress=float(row.progress or 0),
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
        completed_at=row.completed_at,
        organization_name=target.organization_name if target else None,
    )


class SqlAlchemyInfrastructureRepository(InfrastructureRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_job(
        self,
        *,
        target_value: str,
        target_kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
        input_payload: dict[str, Any],
    ) -> InfrastructureJob:
        target = InfrastructureTargetModel(
            id=uuid4(),
            value=target_value.strip(),
            kind=target_kind.value,
            organization_name=organization_name,
        )
        self._session.add(target)
        await self._session.flush()
        job = InfrastructureJobModel(
            id=uuid4(),
            target_id=target.id,
            status=JobStatus.QUEUED.value,
            progress=0.0,
            input_payload=input_payload or {},
            result={},
            created_by=created_by,
        )
        self._session.add(job)
        await self._session.flush()
        result = await self._session.execute(
            select(InfrastructureJobModel)
            .options(selectinload(InfrastructureJobModel.target))
            .where(InfrastructureJobModel.id == job.id)
        )
        return _to_entity(result.scalar_one())

    async def get_job(self, job_id: UUID) -> Optional[InfrastructureJob]:
        result = await self._session.execute(
            select(InfrastructureJobModel)
            .options(selectinload(InfrastructureJobModel.target))
            .where(InfrastructureJobModel.id == job_id)
        )
        row = result.scalar_one_or_none()
        return _to_entity(row) if row else None

    async def list_jobs(
        self, *, limit: int = 50, offset: int = 0
    ) -> Sequence[InfrastructureJob]:
        result = await self._session.execute(
            select(InfrastructureJobModel)
            .options(selectinload(InfrastructureJobModel.target))
            .order_by(InfrastructureJobModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return [_to_entity(r) for r in result.scalars().all()]

    async def mark_running(self, job_id: UUID) -> None:
        row = await self._session.get(InfrastructureJobModel, job_id)
        if row is None:
            return
        row.status = JobStatus.RUNNING.value
        row.progress = 0.05
        await self._session.flush()

    async def update_progress(self, job_id: UUID, progress: float) -> None:
        row = await self._session.get(InfrastructureJobModel, job_id)
        if row is None:
            return
        row.progress = max(0.0, min(1.0, progress))
        await self._session.flush()

    async def save_result(
        self,
        job_id: UUID,
        result: InfrastructureIntelligenceObject,
        *,
        status: str,
        error_message: Optional[str] = None,
    ) -> InfrastructureJob:
        row = await self._session.get(InfrastructureJobModel, job_id)
        if row is None:
            raise ValueError("job not found")
        row.result = result.model_dump(mode="json")
        row.status = status
        row.progress = 1.0
        row.error_message = error_message
        row.completed_at = datetime.now(timezone.utc)

        await self._session.execute(
            delete(InfrastructureAssetModel).where(
                InfrastructureAssetModel.job_id == job_id
            )
        )
        for asset in result.assets:
            self._session.add(
                InfrastructureAssetModel(
                    id=uuid4(),
                    job_id=job_id,
                    asset_id=asset.asset_id,
                    hostname=asset.hostname,
                    payload=asset.model_dump(mode="json"),
                )
            )
        await self._session.flush()
        loaded = await self.get_job(job_id)
        assert loaded is not None
        return loaded
