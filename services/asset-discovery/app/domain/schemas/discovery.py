"""Canonical Asset Discovery Object schema."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class FlexibleModel(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class DiscoveredAsset(FlexibleModel):
    asset_id: UUID = Field(default_factory=uuid4)
    hostname: str
    root_domain: Optional[str] = None
    fqdn: str
    discovery_source: list[str] = Field(default_factory=list)
    discovery_time: Optional[datetime] = None
    confidence: float = 0.0
    status: str = "discovered"  # discovered|resolved|unresolved|invalid
    resolved_ips: list[str] = Field(default_factory=list)
    records: dict[str, list[str]] = Field(default_factory=dict)
    ttl: Optional[int] = None
    dnssec: Optional[bool] = None


class ScanMetadata(FlexibleModel):
    scan_id: UUID = Field(default_factory=uuid4)
    parent_scan_id: Optional[UUID] = None
    pipeline_stage: str = "asset_discovery"
    scan_status: str = "completed"
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    execution_time: Optional[float] = None
    workflow_version: str = "1.0.0"
    plugin_versions: dict[str, str] = Field(default_factory=dict)
    plugins_run: list[str] = Field(default_factory=list)
    plugins_skipped: list[str] = Field(default_factory=list)
    plugins_failed: list[str] = Field(default_factory=list)


class TargetInfo(FlexibleModel):
    value: str
    kind: str
    organization_name: Optional[str] = None


class RootDomainInfo(FlexibleModel):
    domain: Optional[str] = None
    sources: list[str] = Field(default_factory=list)


class ResolvedIp(FlexibleModel):
    ip: str
    hostnames: list[str] = Field(default_factory=list)
    asn: Optional[int] = None
    cidr: Optional[str] = None


class RelationshipEdge(FlexibleModel):
    source_id: str
    source_type: str
    target_id: str
    target_type: str
    relation: str
    confidence: float = 1.0
    evidence: list[str] = Field(default_factory=list)


class ValidationSummary(FlexibleModel):
    total_assets: int = 0
    resolved: int = 0
    unresolved: int = 0
    invalid: int = 0
    method: str = "dnspython"
    dns_record_types: list[str] = Field(
        default_factory=lambda: ["A", "AAAA", "CNAME", "NS", "MX", "TXT"]
    )


class DiscoveryConfidence(FlexibleModel):
    overall: float = 0.0
    reasoning: list[str] = Field(default_factory=list)
    discovery_count: int = 0
    validated: int = 0


class PipelineStatus(FlexibleModel):
    stage: str = "asset_discovery"
    status: str = "completed"
    next_stage: str = "asset_intelligence"
    message: str = "Discovery complete — ready for Asset Intelligence"


class PluginDiagnostic(FlexibleModel):
    plugin: str
    status: str
    execution_time_ms: float = 0.0
    assets_found: int = 0
    error: Optional[str] = None
    skipped_reason: Optional[str] = None


class AssetDiscoveryObject(FlexibleModel):
    """Normalized discovery output — no vulns, fingerprinting, WHOIS, or risk."""

    schema_version: str = "1.0.0"
    object_type: str = "asset_discovery"

    scan_metadata: ScanMetadata = Field(default_factory=ScanMetadata)
    target: TargetInfo
    root_domain: RootDomainInfo = Field(default_factory=RootDomainInfo)
    subdomains: list[DiscoveredAsset] = Field(default_factory=list)
    related_domains: list[str] = Field(default_factory=list)
    resolved_ips: list[ResolvedIp] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)
    asns: list[dict[str, Any]] = Field(default_factory=list)
    relationships: list[RelationshipEdge] = Field(default_factory=list)
    validation: ValidationSummary = Field(default_factory=ValidationSummary)
    confidence: DiscoveryConfidence = Field(default_factory=DiscoveryConfidence)
    pipeline_status: PipelineStatus = Field(default_factory=PipelineStatus)
    next_actions: list[str] = Field(
        default_factory=lambda: [
            "Run Asset Intelligence Pipeline",
            "Run Port Scan",
            "Run HTTP Fingerprinting",
        ]
    )
    plugin_diagnostics: list[PluginDiagnostic] = Field(default_factory=list)
