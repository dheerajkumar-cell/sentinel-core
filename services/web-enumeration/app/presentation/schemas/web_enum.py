"""Web enumeration request/response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class WebEnumScanRequest(BaseModel):
    """Start a web enumeration job.

    Provide either `hosts` and/or a single `value` (domain/host).
    Optionally pass `discovery_job_id` — the service will try to use
    resolved hosts from that discovery job when `hosts` is empty.
    """

    value: str = Field(..., min_length=1, max_length=1024, description="Primary target label")
    hosts: list[str] = Field(
        default_factory=list,
        description="Hosts/FQDNs to probe (defaults to [value] if empty)",
    )
    discovery_job_id: Optional[str] = Field(
        default=None, description="Optional discovery job to pull resolved FQDNs from"
    )
    sync: bool = False


class JobResponse(BaseModel):
    id: UUID
    target_value: str
    hosts: list[str] = Field(default_factory=list)
    status: str
    progress: float = 0.0
    result: Optional[dict[str, Any]] = None
    error_message: Optional[str] = None
    discovery_job_id: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class JobListResponse(BaseModel):
    items: list[JobResponse]
