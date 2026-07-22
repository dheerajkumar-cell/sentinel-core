"""Repository contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional, Sequence
from uuid import UUID

from app.domain.entities.discovery import DiscoveryJob, TargetKind
from app.domain.schemas.discovery import AssetDiscoveryObject


class DiscoveryRepository(ABC):
    @abstractmethod
    async def create_job(
        self,
        *,
        target_value: str,
        target_kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
    ) -> DiscoveryJob:
        raise NotImplementedError

    @abstractmethod
    async def get_job(self, job_id: UUID) -> Optional[DiscoveryJob]:
        raise NotImplementedError

    @abstractmethod
    async def list_jobs(self, *, limit: int = 50, offset: int = 0) -> Sequence[DiscoveryJob]:
        raise NotImplementedError

    @abstractmethod
    async def mark_running(self, job_id: UUID) -> None:
        raise NotImplementedError

    @abstractmethod
    async def update_progress(self, job_id: UUID, progress: float) -> None:
        raise NotImplementedError

    @abstractmethod
    async def save_result(
        self,
        job_id: UUID,
        result: AssetDiscoveryObject,
        *,
        status: str,
        error_message: Optional[str] = None,
    ) -> DiscoveryJob:
        raise NotImplementedError

    @abstractmethod
    async def delete_job(self, job_id: UUID) -> bool:
        raise NotImplementedError
