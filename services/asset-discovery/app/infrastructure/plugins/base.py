"""Plugin contracts for Asset Discovery Engine."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.domain.entities.discovery import DiscoveryTarget


@dataclass
class RawFinding:
    hostname: str
    source: str
    evidence: Optional[str] = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class DiscoveryResult:
    plugin: str
    findings: list[RawFinding] = field(default_factory=list)
    cidrs: list[str] = field(default_factory=list)
    asns: list[dict[str, Any]] = field(default_factory=list)
    related_domains: list[str] = field(default_factory=list)
    skipped: bool = False
    skipped_reason: Optional[str] = None
    error: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None

    def mark_done(self) -> None:
        self.completed_at = datetime.now(timezone.utc)


class DiscoveryPlugin(ABC):
    """Independent discovery source plugin."""

    name: str = "base"
    version: str = "1.0.0"
    requires_api_key: bool = False
    requires_binary: Optional[str] = None

    async def initialize(self, context: dict[str, Any]) -> None:
        self._context = context

    @abstractmethod
    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        raise NotImplementedError

    def normalize(self, result: DiscoveryResult) -> list[RawFinding]:
        """Normalize plugin-specific payload into RawFinding list."""
        return list(result.findings)

    async def validate(self) -> bool:
        """Return True if plugin is ready to run."""
        return True

    async def cleanup(self) -> None:
        return None
