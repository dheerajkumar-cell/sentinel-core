"""Domain entities for target intelligence profiles."""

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
class TargetInput:
    value: str
    kind: TargetKind
    organization_name: Optional[str] = None


@dataclass
class IntelligenceProfile:
    """Backward-compatible profile; may include Asset Intelligence v2 keys."""

    target: dict[str, Any]
    organization: dict[str, Any] = field(default_factory=dict)
    whois: dict[str, Any] = field(default_factory=dict)
    asn: list[dict[str, Any]] = field(default_factory=list)
    dns: list[dict[str, Any]] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)
    cloud: list[dict[str, Any]] = field(default_factory=list)
    related_domains: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    confidence_score: float = 0.0
    # Full canonical object dump (v2+) stored alongside legacy fields
    enriched: dict[str, Any] = field(default_factory=dict)

    def to_storage_dict(self) -> dict[str, Any]:
        if self.enriched:
            return dict(self.enriched)
        return {
            "target": self.target,
            "organization": self.organization,
            "whois": self.whois,
            "asn": self.asn,
            "dns": self.dns,
            "certificates": self.certificates,
            "cloud": self.cloud,
            "related_domains": self.related_domains,
            "metadata": self.metadata,
            "confidence_score": self.confidence_score,
        }

    @classmethod
    def from_storage_dict(cls, data: dict[str, Any]) -> "IntelligenceProfile":
        return cls(
            target=data.get("target") or {},
            organization=data.get("organization") or {},
            whois=data.get("whois") or {},
            asn=data.get("asn") or [],
            dns=data.get("dns") or [],
            certificates=data.get("certificates") or [],
            cloud=data.get("cloud") or [],
            related_domains=data.get("related_domains") or [],
            metadata=data.get("metadata") or {},
            confidence_score=float(data.get("confidence_score") or 0),
            enriched=data if data.get("schema_version") or data.get("scan_metadata") else {},
        )


@dataclass
class IntelligenceJob:
    id: UUID
    target_value: str
    target_kind: TargetKind
    status: JobStatus
    profile: Optional[IntelligenceProfile] = None
    error_message: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
