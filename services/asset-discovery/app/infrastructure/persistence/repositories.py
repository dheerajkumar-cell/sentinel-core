"""SQLAlchemy discovery repository."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional, Sequence
from uuid import UUID, uuid4

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.domain.entities.discovery import DiscoveryJob, JobStatus, TargetKind
from app.domain.repositories.discovery_repository import DiscoveryRepository
from app.domain.schemas.discovery import AssetDiscoveryObject
from app.infrastructure.persistence.models import (
    DiscoveredAssetModel,
    DiscoveryJobModel,
    DiscoveryTargetModel,
)


def _to_entity(row: DiscoveryJobModel) -> DiscoveryJob:
    target = row.target
    return DiscoveryJob(
        id=row.id,
        target_value=target.value if target else "",
        target_kind=TargetKind(target.kind) if target else TargetKind.DOMAIN,
        status=JobStatus(row.status),
        result=row.result or None,
        error_message=row.error_message,
        progress=float(row.progress or 0),
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
        completed_at=row.completed_at,
        organization_name=target.organization_name if target else None,
    )


class SqlAlchemyDiscoveryRepository(DiscoveryRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_job(
        self,
        *,
        target_value: str,
        target_kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
    ) -> DiscoveryJob:
        target = DiscoveryTargetModel(
            id=uuid4(),
            value=target_value.strip(),
            kind=target_kind.value,
            organization_name=organization_name,
        )
        self._session.add(target)
        await self._session.flush()
        job = DiscoveryJobModel(
            id=uuid4(),
            target_id=target.id,
            status=JobStatus.QUEUED.value,
            progress=0.0,
            result={},
            created_by=created_by,
        )
        self._session.add(job)
        await self._session.flush()
        result = await self._session.execute(
            select(DiscoveryJobModel)
            .options(selectinload(DiscoveryJobModel.target))
            .where(DiscoveryJobModel.id == job.id)
        )
        return _to_entity(result.scalar_one())

    async def get_job(self, job_id: UUID) -> Optional[DiscoveryJob]:
        result = await self._session.execute(
            select(DiscoveryJobModel)
            .options(selectinload(DiscoveryJobModel.target))
            .where(DiscoveryJobModel.id == job_id)
        )
        row = result.scalar_one_or_none()
        return _to_entity(row) if row else None

    async def list_jobs(self, *, limit: int = 50, offset: int = 0) -> Sequence[DiscoveryJob]:
        result = await self._session.execute(
            select(DiscoveryJobModel)
            .options(selectinload(DiscoveryJobModel.target))
            .order_by(DiscoveryJobModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return [_to_entity(r) for r in result.scalars().all()]

    async def mark_running(self, job_id: UUID) -> None:
        row = await self._session.get(DiscoveryJobModel, job_id)
        if row is None:
            return
        row.status = JobStatus.RUNNING.value
        row.progress = 0.05
        await self._session.flush()

    async def update_progress(self, job_id: UUID, progress: float) -> None:
        row = await self._session.get(DiscoveryJobModel, job_id)
        if row is None:
            return
        row.progress = max(0.0, min(1.0, progress))
        await self._session.flush()

    async def save_result(
        self,
        job_id: UUID,
        result: AssetDiscoveryObject,
        *,
        status: str,
        error_message: Optional[str] = None,
    ) -> DiscoveryJob:
        row = await self._session.get(DiscoveryJobModel, job_id)
        if row is None:
            raise ValueError("job not found")
        payload = result.model_dump(mode="json")
        row.result = payload
        row.status = status
        row.progress = 1.0
        row.error_message = error_message
        row.completed_at = datetime.now(timezone.utc)
        for asset in result.subdomains[:2000]:
            self._session.add(
                DiscoveredAssetModel(
                    id=uuid4(),
                    job_id=job_id,
                    fqdn=asset.fqdn,
                    root_domain=asset.root_domain,
                    payload=asset.model_dump(mode="json"),
                )
            )
        await self._session.flush()
        loaded = await self._session.execute(
            select(DiscoveryJobModel)
            .options(selectinload(DiscoveryJobModel.target))
            .where(DiscoveryJobModel.id == job_id)
        )
        return _to_entity(loaded.scalar_one())

    async def delete_job(self, job_id: UUID) -> bool:
        row = await self._session.get(DiscoveryJobModel, job_id)
        if row is None:
            return False
        target_id = row.target_id
        await self._session.execute(
            delete(DiscoveredAssetModel).where(DiscoveredAssetModel.job_id == job_id)
        )
        await self._session.delete(row)
        await self._session.flush()
        # Remove orphan target if no other jobs reference it
        remaining = await self._session.execute(
            select(DiscoveryJobModel.id).where(DiscoveryJobModel.target_id == target_id).limit(1)
        )
        if remaining.scalar_one_or_none() is None:
            target = await self._session.get(DiscoveryTargetModel, target_id)
            if target is not None:
                await self._session.delete(target)
        await self._session.flush()
        return True
