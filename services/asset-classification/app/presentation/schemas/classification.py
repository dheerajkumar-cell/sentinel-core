"""API request/response schemas for classification."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.schemas.classification import AssetClassificationObject

TargetKindLiteral = Literal["domain", "organization", "ip", "cidr", "asn"]


class ClassifyRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=1024)
    kind: TargetKindLiteral = "domain"
    organization_name: Optional[str] = Field(None, max_length=512)
    discovery_result: dict[str, Any] = Field(
        ...,
        description="AssetDiscoveryObject (or compatible) to classify",
    )
    intelligence_profile: Optional[dict[str, Any]] = Field(
        None,
        description="Optional AssetIntelligence profile for cloud hints",
    )
    use_cache: bool = False
    sync: bool = Field(
        default=False,
        description="If true, run inline. Prefer false + poll job status.",
    )


class JobResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: UUID
    target_value: str
    target_kind: str
    status: str
    progress: float = 0.0
    result: Optional[AssetClassificationObject] = None
    error_message: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class JobListResponse(BaseModel):
    items: list[JobResponse]
    count: int
