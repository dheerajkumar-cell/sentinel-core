"""API schemas for infrastructure discovery."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.schemas.infrastructure import (
    AssetInfrastructure,
    InfrastructureIntelligenceObject,
)

TargetKindLiteral = Literal["domain", "organization", "ip", "cidr", "asn"]


class ScanRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=1024)
    kind: TargetKindLiteral = "domain"
    organization_name: Optional[str] = Field(None, max_length=512)
    classification_result: dict[str, Any] = Field(
        ...,
        description="AssetClassificationObject — Live/External assets are scanned",
    )
    discovery_result: Optional[dict[str, Any]] = None
    intelligence_profile: Optional[dict[str, Any]] = None
    use_cache: bool = False
    sync: bool = False


class JobResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: UUID
    target_value: str
    target_kind: str
    status: str
    progress: float = 0.0
    result: Optional[InfrastructureIntelligenceObject] = None
    error_message: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class JobListResponse(BaseModel):
    items: list[JobResponse]
    count: int


class PortsResponse(BaseModel):
    job_id: UUID
    ports: list[dict[str, Any]]
    count: int


class TechnologiesResponse(BaseModel):
    job_id: UUID
    technologies: list[dict[str, Any]]
    count: int


class AssetDetailResponse(BaseModel):
    job_id: UUID
    asset: AssetInfrastructure
