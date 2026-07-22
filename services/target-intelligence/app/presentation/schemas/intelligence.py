"""API schemas for target intelligence."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.schemas.asset_intelligence import AssetIntelligenceObject


TargetKindLiteral = Literal["domain", "organization", "ip", "cidr", "asn"]


class GatherRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=1024, description="Domain, org, IP, CIDR, or ASN")
    kind: TargetKindLiteral = "domain"
    organization_name: Optional[str] = Field(None, max_length=512)
    use_cache: bool = True
    sync: bool = Field(
        default=False,
        description="If true, gather inline (may take >30s). Prefer false + poll /jobs/{id}.",
    )


class ProfileResponse(AssetIntelligenceObject):
    """Canonical Asset Intelligence Object (schema_version 2.0.0).

    Keeps all legacy fields (target, organization, whois, asn, dns,
    certificates, cloud, related_domains, metadata, confidence_score) and
    adds scan_metadata, asset, subdomain_intelligence, infrastructure,
    cloud_intelligence, certificate_intelligence, technology_hints,
    email_security, passive_osint, dns_intelligence, relationships,
    confidence, pipeline_recommendations, quality_metrics,
    adapter_diagnostics, and security_hints for downstream pipeline stages.
    """

    model_config = ConfigDict(extra="allow", populate_by_name=True)


class JobResponse(BaseModel):
    id: UUID
    target_value: str
    target_kind: str
    status: str
    profile: Optional[ProfileResponse] = None
    error_message: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class JobListResponse(BaseModel):
    items: list[JobResponse]
    count: int
