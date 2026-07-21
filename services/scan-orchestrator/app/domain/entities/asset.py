"""Asset domain entity."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional
from uuid import UUID


@dataclass
class Asset:
    id: UUID
    scan_job_id: UUID
    identifier: str
    asset_type: str = "host"
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: Optional[datetime] = None
