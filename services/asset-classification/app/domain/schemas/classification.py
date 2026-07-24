"""Asset Classification result schemas (enrichment object)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class FlexibleModel(BaseModel):
    model_config = ConfigDict(extra="allow")


AssetState = Literal["Live", "Dead", "Unknown"]
Exposure = Literal["External", "Internal", "Unknown"]
NetworkType = Literal["public", "private", "loopback", "link_local", "mixed", "unknown"]
DnsHealth = Literal[
    "Healthy",
    "Broken",
    "Dangling Candidate",
    "Wildcard",
    "Misconfigured",
    "Unknown",
]
DanglingStatus = Literal["Healthy", "Potential Dangling", "Broken DNS", "Unknown"]


class AssetClassification(FlexibleModel):
    """Per-asset classification block."""

    hostname: str
    fqdn: str
    ip: list[str] = Field(default_factory=list)
    asset_type: str = "hostname"
    asset_state: AssetState = "Unknown"
    exposure: Exposure = "Unknown"
    internet_reachable: Optional[bool] = None
    network_type: NetworkType = "unknown"
    cloud_provider: Optional[str] = None
    cdn: Optional[str] = None
    load_balancer: Optional[str] = None
    reverse_proxy: Optional[str] = None
    dns_health: DnsHealth = "Unknown"
    dangling_candidate: DanglingStatus = "Unknown"
    dnssec: Optional[bool] = None
    email_configured: Optional[bool] = None
    dns_stale: Optional[bool] = None
    wildcard_dns: bool = False
    confidence: float = 0.0
    reasoning: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    classification: dict[str, Any] = Field(
        default_factory=dict,
        description="Nested classification block matching product schema",
    )


class ClassificationSummary(FlexibleModel):
    total_assets: int = 0
    external_assets: int = 0
    internal_assets: int = 0
    unknown_assets: int = 0
    live_assets: int = 0
    dead_assets: int = 0
    dangling_dns_candidates: int = 0
    broken_dns_records: int = 0
    wildcard_dns: int = 0
    cloud_hosted_assets: int = 0
    cdn_protected_assets: int = 0


class AssetClassificationObject(FlexibleModel):
    """Canonical classification enrichment object."""

    schema_version: str = "1.0.0"
    object_type: Literal["asset_classification"] = "asset_classification"
    target: dict[str, Any] = Field(default_factory=dict)
    classified_at: Optional[datetime] = None
    summary: ClassificationSummary = Field(default_factory=ClassificationSummary)
    assets: list[AssetClassification] = Field(default_factory=list)
    pipeline_status: dict[str, Any] = Field(
        default_factory=lambda: {
            "stage": "asset_classification",
            "status": "completed",
            "next_stage": "asset_scan_report",
        }
    )
    source_refs: dict[str, Any] = Field(
        default_factory=dict,
        description="References to discovery / intelligence inputs",
    )
