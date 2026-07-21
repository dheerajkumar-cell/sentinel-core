"""Scan job domain entities and enums (contracts only — no scanner execution)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional
from uuid import UUID


class ScanStatus(str, Enum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanStage(str, Enum):
    """Pipeline stage contracts — execution is intentionally deferred."""

    DISCOVERY = "discovery"
    VALIDATION = "validation"
    ENUMERATION = "enumeration"
    VULNERABILITY = "vulnerability"
    INTELLIGENCE = "intelligence"


@dataclass
class ScanJob:
    id: UUID
    tenant_id: Optional[str]
    name: str
    target: str
    status: ScanStatus
    current_stage: Optional[ScanStage] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
