"""ManageScans use case — job lifecycle only (no scanner execution)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional, Sequence
from uuid import UUID, uuid4

from fastapi import HTTPException, status

from app.domain.entities.scan_job import ScanJob, ScanStatus
from app.domain.repositories.scan_repository import ScanRepository
from sentinel_common.logging import get_logger
from sentinel_common.messaging import RK_SCAN_REQUESTED, MessageBus

logger = get_logger(__name__)


class ManageScans:
    def __init__(
        self,
        repository: ScanRepository,
        message_bus: Optional[MessageBus] = None,
    ) -> None:
        self._repo = repository
        self._bus = message_bus

    async def create(
        self,
        *,
        name: str,
        target: str,
        created_by: Optional[str] = None,
        tenant_id: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> ScanJob:
        job = ScanJob(
            id=uuid4(),
            tenant_id=tenant_id,
            name=name,
            target=target,
            status=ScanStatus.QUEUED,
            created_by=created_by,
            metadata=metadata or {},
        )
        created = await self._repo.create(job)
        await self._publish_requested(created)
        return created

    async def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> Sequence[ScanJob]:
        return await self._repo.list(limit=limit, offset=offset, status=status)

    async def get(self, scan_id: UUID) -> ScanJob:
        job = await self._repo.get(scan_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
        return job

    async def cancel(self, scan_id: UUID) -> ScanJob:
        job = await self.get(scan_id)
        if job.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Cannot cancel scan in status {job.status.value}",
            )
        job.status = ScanStatus.CANCELLED
        job.completed_at = datetime.now(timezone.utc)
        return await self._repo.update(job)

    async def _publish_requested(self, job: ScanJob) -> None:
        if self._bus is None or not self._bus.connected:
            logger.info("scan_requested_skipped_no_broker", scan_id=str(job.id))
            return
        body = json.dumps(
            {
                "scan_id": str(job.id),
                "name": job.name,
                "target": job.target,
                "status": job.status.value,
                "created_by": job.created_by,
            }
        ).encode("utf-8")
        try:
            await self._bus.publish(RK_SCAN_REQUESTED, body)
            logger.info("scan_requested_published", scan_id=str(job.id))
        except Exception as exc:  # pragma: no cover - broker optional
            logger.warning("scan_requested_publish_failed", scan_id=str(job.id), error=str(exc))
