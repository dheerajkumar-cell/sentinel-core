"""Plugin contracts for Infrastructure Discovery."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass
class PluginContext:
    hostname: str
    ips: list[str]
    open_ports: list[int] = field(default_factory=list)
    # Ports confirmed as HTTP/HTTPS (or likely web) — HTTPX probes only these when set.
    http_ports: list[int] = field(default_factory=list)
    # Optional CIDR ranges for Masscan (e.g. when the scan target kind is cidr).
    cidrs: list[str] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)
    work_dir: str = "/tmp"


@dataclass
class PluginResult:
    plugin: str
    normalized: dict[str, Any] = field(default_factory=dict)
    skipped: bool = False
    skipped_reason: Optional[str] = None
    error: Optional[str] = None
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None

    def mark_done(self) -> None:
        self.completed_at = datetime.now(timezone.utc)


class InfraPlugin(ABC):
    """Replaceable infrastructure scanner plugin."""

    name: str = "base"
    version: str = "1.0.0"
    requires_binary: Optional[str] = None

    async def initialize(self, context: PluginContext) -> None:
        self._context = context

    @abstractmethod
    async def execute(self, context: PluginContext) -> PluginResult:
        raise NotImplementedError

    def normalize(self, result: PluginResult) -> dict[str, Any]:
        """Return only normalized objects — never raw scanner output."""
        return dict(result.normalized)

    async def cleanup(self) -> None:
        return None

    async def validate(self) -> bool:
        return True
