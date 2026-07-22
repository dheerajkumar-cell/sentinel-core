"""Adapter contracts for replaceable intelligence providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from app.domain.entities.profile import TargetInput


class IntelligenceAdapter(ABC):
    name: str

    @abstractmethod
    async def gather(self, target: TargetInput) -> dict[str, Any]:
        """Return a partial contribution to the intelligence profile."""
        raise NotImplementedError
