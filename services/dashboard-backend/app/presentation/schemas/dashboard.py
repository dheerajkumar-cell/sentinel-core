"""Dashboard API schemas."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class OverviewResponse(BaseModel):
    total_scans: int = 0
    queued: int = 0
    running: int = 0
    completed: int = 0
    failed: int = 0
    cancelled: int = 0
    open_findings: int = 0
    risk_score: float = 0.0


class FindingsBreakdownResponse(BaseModel):
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)


class ActivityItem(BaseModel):
    type: str
    id: str
    name: Optional[str] = None
    target: Optional[str] = None
    status: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class ActivityResponse(BaseModel):
    items: list[ActivityItem]
    count: int
