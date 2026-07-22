"""Repository contract for intelligence persistence."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional, Sequence
from uuid import UUID

from app.domain.entities.profile import IntelligenceJob, IntelligenceProfile, TargetKind


class IntelligenceRepository(ABC):
    @abstractmethod
    async def create_job(
        self,
        *,
        target_value: str,
        target_kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
    ) -> IntelligenceJob:
        raise NotImplementedError

    @abstractmethod
    async def get_job(self, job_id: UUID) -> Optional[IntelligenceJob]:
        raise NotImplementedError

    @abstractmethod
    async def list_jobs(self, *, limit: int = 50, offset: int = 0) -> Sequence[IntelligenceJob]:
        raise NotImplementedError

    @abstractmethod
    async def mark_running(self, job_id: UUID) -> None:
        raise NotImplementedError

    @abstractmethod
    async def save_profile(
        self,
        job_id: UUID,
        profile: IntelligenceProfile,
        *,
        status: str,
        error_message: Optional[str] = None,
    ) -> IntelligenceJob:
        raise NotImplementedError
