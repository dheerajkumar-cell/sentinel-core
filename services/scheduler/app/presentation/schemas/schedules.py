"""Schedule API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, Field, model_validator


ScheduleType = Literal["once", "interval", "cron"]
IntervalUnit = Literal["minutes", "hours", "days"]


class ScheduleCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    target: str = Field(..., min_length=1, max_length=1024)
    schedule_type: ScheduleType = "cron"
    cron_expression: Optional[str] = Field(None, min_length=1, max_length=128)
    run_at: Optional[datetime] = None
    interval_value: Optional[int] = Field(None, ge=1, le=525600)
    interval_unit: Optional[IntervalUnit] = None
    enabled: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_by_type(self) -> "ScheduleCreateRequest":
        if self.schedule_type == "once" and self.run_at is None:
            raise ValueError("run_at is required when schedule_type is 'once'")
        if self.schedule_type == "interval" and (
            self.interval_value is None or self.interval_unit is None
        ):
            raise ValueError(
                "interval_value and interval_unit are required when schedule_type is 'interval'"
            )
        if self.schedule_type == "cron" and not self.cron_expression:
            raise ValueError("cron_expression is required when schedule_type is 'cron'")
        return self


class ScheduleUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    cron_expression: Optional[str] = Field(None, min_length=1, max_length=128)
    target: Optional[str] = Field(None, min_length=1, max_length=1024)
    enabled: Optional[bool] = None
    metadata: Optional[dict[str, Any]] = None


class ScheduleResponse(BaseModel):
    id: UUID
    name: str
    cron_expression: str
    target: str
    enabled: bool
    next_run_at: Optional[datetime] = None
    last_run_at: Optional[datetime] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class ScheduleListResponse(BaseModel):
    items: list[ScheduleResponse]
    count: int
