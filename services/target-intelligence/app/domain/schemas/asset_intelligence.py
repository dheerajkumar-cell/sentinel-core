"""Canonical Asset Intelligence Object — production schema.

Backward compatible: legacy fields (target, organization, whois, asn, dns,
certificates, cloud, related_domains, metadata, confidence_score) are retained.
New sections are additive for downstream pipeline stages.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class FlexibleModel(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


# ---------------------------------------------------------------------------
# 1. Scan Metadata
# ---------------------------------------------------------------------------


class ScanMetadata(FlexibleModel):
    scan_id: UUID = Field(default_factory=uuid4)
    parent_scan_id: Optional[UUID] = None
    pipeline_stage: str = "target_intelligence"
    scan_status: str = "completed"
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    execution_time: Optional[float] = Field(
        None, description="Total gather duration in milliseconds"
    )
    workflow_version: str = "1.0.0"
    tool_versions: dict[str, str] = Field(default_factory=dict)
    adapter_versions: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# 2. Asset Information
# ---------------------------------------------------------------------------


class AssetInformation(FlexibleModel):
    asset_id: UUID = Field(default_factory=uuid4)
    asset_type: str = "domain"
    root_domain: Optional[str] = None
    fqdn: Optional[str] = None
    ip_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    reverse_dns: list[str] = Field(default_factory=list)
    asset_tags: list[str] = Field(default_factory=list)
    asset_owner: Optional[str] = None
    environment: Optional[str] = None
    business_unit: Optional[str] = None


# ---------------------------------------------------------------------------
# 3. Subdomain Intelligence
# ---------------------------------------------------------------------------


class SubdomainIntelligence(FlexibleModel):
    discovered_subdomains: list[str] = Field(default_factory=list)
    discovery_source: list[str] = Field(default_factory=list)
    discovery_timestamp: Optional[datetime] = None
    wildcard_detection: bool = False
    duplicate_detection: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# 4. Infrastructure Intelligence
# ---------------------------------------------------------------------------


class GeoPoint(FlexibleModel):
    latitude: Optional[float] = None
    longitude: Optional[float] = None


class InfrastructureIpEnrichment(FlexibleModel):
    ip: str
    asn: Optional[int] = None
    isp: Optional[str] = None
    hosting_provider: Optional[str] = None
    organization: Optional[str] = None
    country: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    reverse_dns: Optional[str] = None


class InfrastructureIntelligence(FlexibleModel):
    ips: list[InfrastructureIpEnrichment] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 5. Cloud Intelligence (enriched)
# ---------------------------------------------------------------------------


class CloudDetection(FlexibleModel):
    provider: str
    service: Optional[str] = None
    confidence: float = 0.0
    evidence: list[str] = Field(default_factory=list)
    category: Optional[str] = None  # cloud|cdn|waf|dns|lb|storage|k8s|container


class CloudIntelligence(FlexibleModel):
    detections: list[CloudDetection] = Field(default_factory=list)
    # Legacy-compatible flat list also mirrored onto root `cloud`


# ---------------------------------------------------------------------------
# 6. Certificate Intelligence (enriched)
# ---------------------------------------------------------------------------


class CertificateDetail(FlexibleModel):
    issuer: Optional[str] = None
    subject: Optional[str] = None
    san: list[str] = Field(default_factory=list)
    wildcard: bool = False
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    expiry: Optional[str] = None
    public_key_algorithm: Optional[str] = None
    signature_algorithm: Optional[str] = None
    certificate_chain: list[str] = Field(default_factory=list)
    ocsp: Optional[str] = None
    hsts: Optional[bool] = None
    transparency_logged: bool = True
    source: str = "certificate_transparency"
    raw: dict[str, Any] = Field(default_factory=dict)


class CertificateIntelligence(FlexibleModel):
    certificates: list[CertificateDetail] = Field(default_factory=list)
    tls_observed: bool = False


# ---------------------------------------------------------------------------
# 7. Technology Hints
# ---------------------------------------------------------------------------


class TechnologyHint(FlexibleModel):
    name: str
    confidence: float = 0.0
    evidence: list[str] = Field(default_factory=list)
    category: Optional[str] = None


class TechnologyHints(FlexibleModel):
    hints: list[TechnologyHint] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 8. Email Security
# ---------------------------------------------------------------------------


class EmailSecurity(FlexibleModel):
    spf: Optional[str] = None
    spf_present: bool = False
    dkim: Optional[str] = None
    dkim_present: bool = False
    dmarc: Optional[str] = None
    dmarc_present: bool = False
    mx: list[str] = Field(default_factory=list)
    mail_provider: Optional[str] = None
    email_security_score: float = 0.0
    missing_configurations: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 9. Passive OSINT
# ---------------------------------------------------------------------------


class PassiveOsintProviderResult(FlexibleModel):
    provider: str
    enabled: bool = False
    status: str = "skipped"
    reason: Optional[str] = None
    records_found: int = 0
    data: dict[str, Any] = Field(default_factory=dict)


class PassiveOsint(FlexibleModel):
    providers: list[PassiveOsintProviderResult] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 10. DNS Intelligence (structured)
# ---------------------------------------------------------------------------


class DnsIntelligence(FlexibleModel):
    A: list[dict[str, Any]] = Field(default_factory=list)
    AAAA: list[dict[str, Any]] = Field(default_factory=list)
    MX: list[dict[str, Any]] = Field(default_factory=list)
    TXT: list[dict[str, Any]] = Field(default_factory=list)
    CAA: list[dict[str, Any]] = Field(default_factory=list)
    NS: list[dict[str, Any]] = Field(default_factory=list)
    SOA: list[dict[str, Any]] = Field(default_factory=list)
    SRV: list[dict[str, Any]] = Field(default_factory=list)
    PTR: list[dict[str, Any]] = Field(default_factory=list)
    CNAME: list[dict[str, Any]] = Field(default_factory=list)
    dnssec: dict[str, Any] = Field(default_factory=dict)
    zone_transfer_status: str = "not_tested_passive_only"
    ttl_analysis: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# 11. Asset Relationships (knowledge-graph ready)
# ---------------------------------------------------------------------------


class RelationshipEdge(FlexibleModel):
    source_id: str
    source_type: str
    target_id: str
    target_type: str
    relation: str
    confidence: float = 1.0
    evidence: list[str] = Field(default_factory=list)


class AssetRelationships(FlexibleModel):
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[RelationshipEdge] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 12. Confidence Engine
# ---------------------------------------------------------------------------


class Confidence(FlexibleModel):
    overall: float = 0.0
    component_scores: dict[str, float] = Field(default_factory=dict)
    reasoning: list[str] = Field(default_factory=list)
    missing_data: list[str] = Field(default_factory=list)
    failed_adapters: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 13. Pipeline Recommendations
# ---------------------------------------------------------------------------


class PipelineRecommendation(FlexibleModel):
    action: str
    priority: Literal["critical", "high", "medium", "low"] = "medium"
    rationale: str = ""
    target_stage: str = ""
    consumes: list[str] = Field(default_factory=list)


class PipelineRecommendations(FlexibleModel):
    recommendations: list[PipelineRecommendation] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 14. Quality Metrics
# ---------------------------------------------------------------------------


class QualityMetrics(FlexibleModel):
    coverage_score: float = 0.0
    discovery_score: float = 0.0
    enrichment_score: float = 0.0
    confidence_score: float = 0.0
    adapter_success_rate: float = 0.0
    missing_information: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 15. Adapter Diagnostics
# ---------------------------------------------------------------------------


class AdapterDiagnostic(FlexibleModel):
    adapter: str
    execution_time_ms: float = 0.0
    status: str = "unknown"
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    retry_count: int = 0
    records_found: int = 0
    cache_status: str = "miss"


class AdapterDiagnostics(FlexibleModel):
    adapters: list[AdapterDiagnostic] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 16. Security Intelligence Hints
# ---------------------------------------------------------------------------


class SecurityHint(FlexibleModel):
    hint: str
    confidence: float = 0.0
    evidence: list[str] = Field(default_factory=list)
    category: Optional[str] = None


class SecurityIntelligenceHints(FlexibleModel):
    hints: list[SecurityHint] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# 17. Canonical Asset Intelligence Object
# ---------------------------------------------------------------------------


class AssetIntelligenceObject(FlexibleModel):
    """Canonical object passed through every Sentinel pipeline stage."""

    schema_version: str = "2.0.0"
    object_type: str = "asset_intelligence"

    # --- Legacy fields (DO NOT REMOVE) ---
    target: dict[str, Any] = Field(default_factory=dict)
    organization: dict[str, Any] = Field(default_factory=dict)
    whois: dict[str, Any] = Field(default_factory=dict)
    asn: list[dict[str, Any]] = Field(default_factory=list)
    dns: list[dict[str, Any]] = Field(default_factory=list)
    certificates: list[dict[str, Any]] = Field(default_factory=list)
    cloud: list[dict[str, Any]] = Field(default_factory=list)
    related_domains: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    confidence_score: float = 0.0

    # --- Enriched sections ---
    scan_metadata: ScanMetadata = Field(default_factory=ScanMetadata)
    asset: AssetInformation = Field(default_factory=AssetInformation)
    subdomain_intelligence: SubdomainIntelligence = Field(default_factory=SubdomainIntelligence)
    infrastructure: InfrastructureIntelligence = Field(default_factory=InfrastructureIntelligence)
    cloud_intelligence: CloudIntelligence = Field(default_factory=CloudIntelligence)
    certificate_intelligence: CertificateIntelligence = Field(
        default_factory=CertificateIntelligence
    )
    technology_hints: TechnologyHints = Field(default_factory=TechnologyHints)
    email_security: EmailSecurity = Field(default_factory=EmailSecurity)
    passive_osint: PassiveOsint = Field(default_factory=PassiveOsint)
    dns_intelligence: DnsIntelligence = Field(default_factory=DnsIntelligence)
    relationships: AssetRelationships = Field(default_factory=AssetRelationships)
    confidence: Confidence = Field(default_factory=Confidence)
    pipeline_recommendations: PipelineRecommendations = Field(
        default_factory=PipelineRecommendations
    )
    quality_metrics: QualityMetrics = Field(default_factory=QualityMetrics)
    adapter_diagnostics: AdapterDiagnostics = Field(default_factory=AdapterDiagnostics)
    security_hints: SecurityIntelligenceHints = Field(
        default_factory=SecurityIntelligenceHints
    )

    def to_legacy_profile_dict(self) -> dict[str, Any]:
        """Flatten to the v1 profile shape plus enriched keys for storage."""
        return self.model_dump(mode="json", by_alias=True)
