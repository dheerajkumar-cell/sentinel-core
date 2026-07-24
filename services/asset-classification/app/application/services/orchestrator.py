"""Orchestrate classification from discovery (+ optional intelligence)."""

from __future__ import annotations

from typing import Any, Optional

from app.application.services.classifier import classify_discovery_result
from app.core.config import Settings
from app.domain.schemas.classification import AssetClassificationObject
from app.infrastructure.dns.resolver import DnsEnricher
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class ClassificationOrchestrator:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._dns = DnsEnricher(settings)

    async def classify(
        self,
        *,
        discovery_result: dict[str, Any],
        intelligence_profile: Optional[dict[str, Any]] = None,
    ) -> AssetClassificationObject:
        enriched = await self._dns.enrich_subdomains(discovery_result)
        result = classify_discovery_result(
            enriched, intelligence=intelligence_profile
        )
        logger.info(
            "classification_complete",
            assets=len(result.assets),
            dangling=result.summary.dangling_dns_candidates,
            external=result.summary.external_assets,
        )
        return result
