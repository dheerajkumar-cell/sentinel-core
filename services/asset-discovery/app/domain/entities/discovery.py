"""Domain entities for Asset Discovery."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional
from uuid import UUID


class TargetKind(str, Enum):
    DOMAIN = "domain"
    ORGANIZATION = "organization"
    IP = "ip"
    CIDR = "cidr"
    ASN = "asn"


class JobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"


@dataclass
class DiscoveryTarget:
    value: str
    kind: TargetKind
    organization_name: Optional[str] = None


@dataclass
class DiscoveryJob:
    id: UUID
    target_value: str
    target_kind: TargetKind
    status: JobStatus
    result: Optional[dict[str, Any]] = None
    error_message: Optional[str] = None
    progress: float = 0.0
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    organization_name: Optional[str] = None
