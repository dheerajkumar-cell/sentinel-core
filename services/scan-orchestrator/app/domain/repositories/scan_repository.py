"""Scan repository port."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional, Sequence
from uuid import UUID

from app.domain.entities.scan_job import ScanJob


class ScanRepository(ABC):
    @abstractmethod
    async def create(self, job: ScanJob) -> ScanJob:
        ...

    @abstractmethod
    async def get(self, scan_id: UUID) -> Optional[ScanJob]:
        ...

    @abstractmethod
    async def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: Optional[str] = None,
    ) -> Sequence[ScanJob]:
        ...

    @abstractmethod
    async def update(self, job: ScanJob) -> ScanJob:
        ...
