"""Infrastructure repository contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional, Sequence
from uuid import UUID

from app.domain.entities.infrastructure import InfrastructureJob, TargetKind
from app.domain.schemas.infrastructure import InfrastructureIntelligenceObject


class InfrastructureRepository(ABC):
    @abstractmethod
    async def create_job(
        self,
        *,
        target_value: str,
        target_kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
        input_payload: dict[str, Any],
    ) -> InfrastructureJob: ...

    @abstractmethod
    async def get_job(self, job_id: UUID) -> Optional[InfrastructureJob]: ...

    @abstractmethod
    async def list_jobs(
        self, *, limit: int = 50, offset: int = 0
    ) -> Sequence[InfrastructureJob]: ...

    @abstractmethod
    async def mark_running(self, job_id: UUID) -> None: ...

    @abstractmethod
    async def update_progress(self, job_id: UUID, progress: float) -> None: ...

    @abstractmethod
    async def save_result(
        self,
        job_id: UUID,
        result: InfrastructureIntelligenceObject,
        *,
        status: str,
        error_message: Optional[str] = None,
    ) -> InfrastructureJob: ...
