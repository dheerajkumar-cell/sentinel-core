"""Shared Infrastructure Intelligence Object contract.

Compatible with infrastructure-discovery's output. Used by downstream
services (e.g. vulnerability-intelligence) for boundary validation.
Extra fields are allowed for forward compatibility with upstream FlexibleModel.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class FlexibleModel(BaseModel):
    model_config = ConfigDict(extra="allow")


class PortInfo(FlexibleModel):
    port: int
    protocol: str = "tcp"
    state: Literal["open", "closed", "filtered", "unknown"] = "unknown"
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    tls: Optional[bool] = None
    host_script_output: list[str] = Field(default_factory=list)
    scanner_sources: list[str] = Field(default_factory=list)
    confidence: float = 0.0


class HttpInfo(FlexibleModel):
    status: Optional[int] = None
    title: Optional[str] = None
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[str] = Field(default_factory=list)
    technologies: list[str] = Field(default_factory=list)
    redirects: list[str] = Field(default_factory=list)
    response_time_ms: Optional[float] = None
    http_version: Optional[str] = None
    https: Optional[bool] = None
    content_length: Optional[int] = None
    content_type: Optional[str] = None
    server: Optional[str] = None
    favicon_hash: Optional[str] = None
    url: Optional[str] = None


class TechnologyInfo(FlexibleModel):
    name: str
    version: Optional[str] = None
    confidence: float = 0.5
    categories: list[str] = Field(default_factory=list)
    source: Optional[str] = None


class ServiceInfo(FlexibleModel):
    port: int
    protocol: str = "tcp"
    service: Optional[str] = None
    version: Optional[str] = None
    tls: Optional[bool] = None
    confidence: float = 0.0


class ScreenshotInfo(FlexibleModel):
    url: Optional[str] = None
    hostname: Optional[str] = None
    path: Optional[str] = None
    content_type: Optional[str] = None
    captured_at: Optional[datetime] = None
    status: Optional[str] = None


class AssetInfrastructure(FlexibleModel):
    asset_id: str
    asset: Optional[str] = None
    hostname: str
    ip: list[str] = Field(default_factory=list)
    ports: list[PortInfo] = Field(default_factory=list)
    services: list[ServiceInfo] = Field(default_factory=list)
    http: Optional[HttpInfo] = None
    operating_system: Optional[str] = None
    technologies: list[TechnologyInfo] = Field(default_factory=list)
    screenshots: list[ScreenshotInfo] = Field(default_factory=list)
    scan_metadata: dict[str, Any] = Field(default_factory=dict)
    skipped: bool = False
    skipped_reason: Optional[str] = None
    # Optional extensions from web-enum / other stages
    directories: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    apis: list[str] = Field(default_factory=list)
    certificates: list[dict[str, Any]] = Field(default_factory=list)


class InfrastructureSummary(FlexibleModel):
    total_hosts: int = 0
    total_live_hosts: int = 0
    total_live_assets: int = 0
    assets_scanned: int = 0
    assets_skipped: int = 0
    total_open_ports: int = 0
    open_ports: int = 0
    services: int = 0
    http_services: int = 0
    https_services: int = 0
    screenshots: int = 0
    top_technologies: list[dict[str, Any]] = Field(default_factory=list)
    operating_systems: list[dict[str, Any]] = Field(default_factory=list)
    most_common_ports: list[dict[str, Any]] = Field(default_factory=list)
    most_common_services: list[dict[str, Any]] = Field(default_factory=list)
    most_common_technologies: list[dict[str, Any]] = Field(default_factory=list)
    top_web_servers: list[dict[str, Any]] = Field(default_factory=list)
    top_frameworks: list[dict[str, Any]] = Field(default_factory=list)


class InfrastructureIntelligenceObject(FlexibleModel):
    """Canonical Infrastructure Intelligence Object (shared contract)."""

    schema_version: str = "1.0.0"
    object_type: Literal["infrastructure_intelligence"] = "infrastructure_intelligence"
    target: dict[str, Any] = Field(default_factory=dict)
    scanned_at: Optional[datetime] = None
    summary: InfrastructureSummary = Field(default_factory=InfrastructureSummary)
    assets: list[AssetInfrastructure] = Field(default_factory=list)
    scan_metadata: dict[str, Any] = Field(default_factory=dict)
    pipeline_status: dict[str, Any] = Field(default_factory=dict)
    source_refs: dict[str, Any] = Field(default_factory=dict)
