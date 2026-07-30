"""Classification repository contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional, Sequence
from uuid import UUID

from app.domain.entities.classification import ClassificationJob, TargetKind
from app.domain.schemas.classification import AssetClassificationObject


class ClassificationRepository(ABC):
    @abstractmethod
    async def create_job(
        self,
        *,
        target_value: str,
        target_kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
        input_payload: dict[str, Any],
    ) -> ClassificationJob: ...

    @abstractmethod
    async def get_job(self, job_id: UUID) -> Optional[ClassificationJob]: ...

    @abstractmethod
    async def list_jobs(
        self, *, limit: int = 50, offset: int = 0
    ) -> Sequence[ClassificationJob]: ...

    @abstractmethod
    async def mark_running(self, job_id: UUID) -> None: ...

    @abstractmethod
    async def update_progress(self, job_id: UUID, progress: float) -> None: ...

    @abstractmethod
    async def save_result(
        self,
        job_id: UUID,
        result: AssetClassificationObject,
        *,
        status: str,
        error_message: Optional[str] = None,
    ) -> ClassificationJob: ...
