"""Canonical Web Enumeration Object."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class LiveUrl(BaseModel):
    url: str
    host: str
    status_code: Optional[int] = None
    title: Optional[str] = None
    content_length: Optional[int] = None
    content_type: Optional[str] = None
    tech: list[str] = Field(default_factory=list)
    final_url: Optional[str] = None
    source: str = "http_probe"


class WebPath(BaseModel):
    url: str
    host: str
    path: str
    status_code: Optional[int] = None
    content_length: Optional[int] = None
    content_type: Optional[str] = None
    source: str = "path_probe"


class ApiEndpoint(BaseModel):
    url: str
    host: str
    path: str
    method: str = "GET"
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    source: str
    spec_url: Optional[str] = None
    operation_id: Optional[str] = None


class PluginDiagnostic(BaseModel):
    plugin: str
    status: str
    execution_time_ms: Optional[float] = None
    items_found: int = 0
    error: Optional[str] = None
    skipped_reason: Optional[str] = None


class WebEnumerationObject(BaseModel):
    schema_version: str = "1.1.0"
    object_type: str = "web_enumeration"
    target: str
    hosts_input: list[str] = Field(default_factory=list)
    live_urls: list[LiveUrl] = Field(default_factory=list)
    paths: list[WebPath] = Field(default_factory=list)
    api_endpoints: list[ApiEndpoint] = Field(default_factory=list)
    plugins_run: list[str] = Field(default_factory=list)
    plugins_skipped: list[str] = Field(default_factory=list)
    plugins_failed: list[str] = Field(default_factory=list)
    plugin_diagnostics: list[PluginDiagnostic] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
