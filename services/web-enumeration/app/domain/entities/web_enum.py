from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional
from uuid import UUID


class JobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"


@dataclass
class WebEnumJob:
    id: UUID
    target_value: str
    hosts: list[str]
    status: JobStatus
    progress: float = 0.0
    result: dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None
    created_by: Optional[str] = None
    discovery_job_id: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
