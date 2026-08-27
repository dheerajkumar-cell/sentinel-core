"""Discovery orchestrator — concurrent plugins, dedupe, validate, relationships."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Optional
from uuid import UUID, uuid4

from app.core.config import Settings
from app.domain.entities.discovery import DiscoveryTarget, TargetKind
from app.domain.schemas.discovery import (
    AssetDiscoveryObject,
    DiscoveryConfidence,
    DiscoveredAsset,
    PipelineStatus,
    PluginDiagnostic,
    RelationshipEdge,
    ResolvedIp,
    RootDomainInfo,
    ScanMetadata,
    TargetInfo,
    ValidationSummary,
)
from app.infrastructure.http.client import HttpClient
from app.infrastructure.plugins.base import DiscoveryPlugin, DiscoveryResult
from app.infrastructure.plugins.helpers import clean_hostname, root_domain, unique_sorted
from app.infrastructure.plugins.registry import build_plugins
from app.infrastructure.validation.dns_validator import DnsValidator
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressCallback = Callable[[dict[str, Any]], Awaitable[None] | None]


class DiscoveryOrchestrator:
    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http
        self._plugins = build_plugins(settings, http)
        self._validator = DnsValidator(timeout=settings.plugin_timeout_seconds)

    async def discover(
        self,
        target: DiscoveryTarget,
        *,
        job_id: Optional[UUID] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> AssetDiscoveryObject:
        started = datetime.now(timezone.utc)
        scan_id = job_id or uuid4()
        diagnostics: list[PluginDiagnostic] = []
        plugin_results: list[DiscoveryResult] = []

        async def _emit(payload: dict[str, Any]) -> None:
            if on_progress:
                maybe = on_progress(payload)
                if asyncio.iscoroutine(maybe):
                    await maybe

        await _emit({"event": "started", "scan_id": str(scan_id), "plugins": len(self._plugins)})

        async def _run(plugin: DiscoveryPlugin) -> DiscoveryResult:
            t0 = time.perf_counter()
            try:
                await plugin.initialize({"settings": self._settings})
                if not await plugin.validate():
                    result = DiscoveryResult(
                        plugin=plugin.name,
                        skipped=True,
                        skipped_reason="validate_failed",
                    )
                    result.mark_done()
                else:
                    result = await asyncio.wait_for(
                        plugin.discover(target),
                        timeout=self._settings.plugin_timeout_seconds,
                    )
                await plugin.cleanup()
            except asyncio.TimeoutError:
                result = DiscoveryResult(plugin=plugin.name, error="timeout")
                result.mark_done()
            except Exception as exc:
                logger.warning("plugin_failed", plugin=plugin.name, error=str(exc))
                result = DiscoveryResult(plugin=plugin.name, error=str(exc)[:500])
                result.mark_done()
            elapsed = (time.perf_counter() - t0) * 1000
            status = "ok"
            if result.skipped:
                status = "skipped"
            elif result.error:
                status = "error"
            diagnostics.append(
                PluginDiagnostic(
                    plugin=plugin.name,
                    status=status,
                    execution_time_ms=elapsed,
                    assets_found=len(result.findings),
                    error=result.error,
                    skipped_reason=result.skipped_reason,
                )
            )
            await _emit(
                {
                    "event": "plugin_complete",
                    "plugin": plugin.name,
                    "status": status,
                    "assets_found": len(result.findings),
                }
            )
            return result

        plugin_results = list(
            await asyncio.gather(*[_run(p) for p in self._plugins])
        )

        # Deduplicate hostnames across plugins
        by_host: dict[str, DiscoveredAsset] = {}
        related: set[str] = set()
        cidrs: set[str] = set()
        asns: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)

        root = None
        if target.kind == TargetKind.DOMAIN:
            root = target.value.strip(".").lower()
            related.add(root)

        for pr in plugin_results:
            related.update(pr.related_domains)
            cidrs.update(pr.cidrs)
            asns.extend(pr.asns)
            for finding in pr.findings:
                host = clean_hostname(finding.hostname)
                if not host:
                    continue
                extra_ips = unique_sorted(
                    [str(ip) for ip in (finding.extra.get("ips") or []) if ip]
                )
                if host not in by_host:
                    by_host[host] = DiscoveredAsset(
                        hostname=host.split(".")[0] if "." in host else host,
                        root_domain=root_domain(host),
                        fqdn=host,
                        discovery_source=[finding.source],
                        discovery_time=now,
                        confidence=0.4,
                        status="discovered",
                        resolved_ips=extra_ips,
                    )
                else:
                    asset = by_host[host]
                    if finding.source not in asset.discovery_source:
                        asset.discovery_source.append(finding.source)
                    if extra_ips:
                        asset.resolved_ips = unique_sorted(
                            [*asset.resolved_ips, *extra_ips]
                        )
                rd = root_domain(host)
                if rd:
                    related.add(rd)

        assets = list(by_host.values())[: self._settings.max_assets_per_scan]
        await _emit({"event": "validation_started", "assets": len(assets)})
        if assets:
            await self._validator.validate_many(assets)

        # Confidence per asset
        for asset in assets:
            sources = len(asset.discovery_source)
            validated = asset.status == "resolved"
            score = min(0.99, 0.35 + 0.15 * sources + (0.25 if validated else 0.0))
            # historical presence heuristic: multiple passive sources
            if sources >= 3:
                score = min(0.99, score + 0.1)
            asset.confidence = round(score, 3)

        resolved_map: dict[str, set[str]] = {}
        for asset in assets:
            for ip in asset.resolved_ips:
                resolved_map.setdefault(ip, set()).add(asset.fqdn)
        resolved_ips = [
            ResolvedIp(ip=ip, hostnames=sorted(hosts))
            for ip, hosts in sorted(resolved_map.items())
        ]

        relationships = self._build_relationships(
            target=target,
            root=root,
            assets=assets,
            resolved_ips=resolved_ips,
            asns=asns,
            cidrs=sorted(cidrs),
        )

        validated = sum(1 for a in assets if a.status == "resolved")
        unresolved = sum(1 for a in assets if a.status == "unresolved")
        overall = 0.0
        reasoning: list[str] = []
        if assets:
            overall = round(sum(a.confidence for a in assets) / len(assets), 3)
            reasoning.append(f"{len(assets)} unique assets after deduplication")
            reasoning.append(f"{validated} DNS-validated")
            multi = sum(1 for a in assets if len(a.discovery_source) > 1)
            if multi:
                reasoning.append(f"{multi} assets confirmed by multiple sources")
        else:
            reasoning.append("No assets discovered")

        completed = datetime.now(timezone.utc)
        plugins_run = [d.plugin for d in diagnostics if d.status == "ok"]
        plugins_skipped = [d.plugin for d in diagnostics if d.status == "skipped"]
        plugins_failed = [d.plugin for d in diagnostics if d.status == "error"]

        status = "completed"
        if not assets and plugins_failed and not plugins_run:
            status = "failed"
        elif not assets or (plugins_failed and assets):
            status = "partial" if assets else ("partial" if plugins_run else "failed")
        if assets and not plugins_failed:
            status = "completed"
        elif assets:
            status = "partial"

        obj = AssetDiscoveryObject(
            scan_metadata=ScanMetadata(
                scan_id=scan_id,
                pipeline_stage="asset_discovery",
                scan_status=status,
                started_at=started,
                completed_at=completed,
                execution_time=max(0.0, (completed - started).total_seconds() * 1000),
                workflow_version="1.0.0",
                plugin_versions={p.name: p.version for p in self._plugins},
                plugins_run=plugins_run,
                plugins_skipped=plugins_skipped,
                plugins_failed=plugins_failed,
            ),
            target=TargetInfo(
                value=target.value,
                kind=target.kind.value,
                organization_name=target.organization_name,
            ),
            root_domain=RootDomainInfo(
                domain=root,
                sources=sorted({s for a in assets for s in a.discovery_source}) if root else [],
            ),
            subdomains=sorted(assets, key=lambda a: a.fqdn),
            related_domains=sorted(related),
            resolved_ips=resolved_ips,
            cidrs=sorted(cidrs),
            asns=asns,
            relationships=relationships,
            validation=ValidationSummary(
                total_assets=len(assets),
                resolved=validated,
                unresolved=unresolved,
                invalid=0,
                method=self._validator.last_method,
            ),
            confidence=DiscoveryConfidence(
                overall=overall,
                reasoning=reasoning,
                discovery_count=len(assets),
                validated=validated,
            ),
            pipeline_status=PipelineStatus(
                stage="asset_discovery",
                status=status,
                next_stage="asset_intelligence",
                message="Discovery complete — ready for Asset Intelligence"
                if assets
                else "Discovery finished with limited results",
            ),
            plugin_diagnostics=diagnostics,
        )
        await _emit({"event": "completed", "status": status, "assets": len(assets)})
        return obj

    def _build_relationships(
        self,
        *,
        target: DiscoveryTarget,
        root: Optional[str],
        assets: list[DiscoveredAsset],
        resolved_ips: list[ResolvedIp],
        asns: list[dict[str, Any]],
        cidrs: list[str],
    ) -> list[RelationshipEdge]:
        edges: list[RelationshipEdge] = []
        org_id = f"org:{(target.organization_name or target.value).lower()}"
        if target.organization_name or target.kind == TargetKind.ORGANIZATION:
            if root:
                edges.append(
                    RelationshipEdge(
                        source_id=org_id,
                        source_type="organization",
                        target_id=f"domain:{root}",
                        target_type="root_domain",
                        relation="owns",
                        evidence=["discovery_target"],
                    )
                )
        if root:
            for asset in assets:
                edges.append(
                    RelationshipEdge(
                        source_id=f"domain:{root}",
                        source_type="root_domain",
                        target_id=f"host:{asset.fqdn}",
                        target_type="subdomain",
                        relation="has_subdomain",
                        confidence=asset.confidence,
                        evidence=asset.discovery_source,
                    )
                )
                for ip in asset.resolved_ips:
                    edges.append(
                        RelationshipEdge(
                            source_id=f"host:{asset.fqdn}",
                            source_type="subdomain",
                            target_id=f"ip:{ip}",
                            target_type="ip",
                            relation="resolves_to",
                            confidence=asset.confidence,
                            evidence=["dns_a_aaaa"],
                        )
                    )
                    # Cloud provider placeholder for knowledge graph
                    edges.append(
                        RelationshipEdge(
                            source_id=f"ip:{ip}",
                            source_type="ip",
                            target_id="cloud:unknown",
                            target_type="cloud_provider",
                            relation="hosted_on_placeholder",
                            confidence=0.1,
                            evidence=["pending_asset_intelligence"],
                        )
                    )
        for asn in asns:
            asn_num = asn.get("asn")
            if asn_num is None:
                continue
            for cidr in cidrs[:50]:
                edges.append(
                    RelationshipEdge(
                        source_id=f"asn:{asn_num}",
                        source_type="asn",
                        target_id=f"cidr:{cidr}",
                        target_type="cidr",
                        relation="announces",
                        evidence=["asn_enumeration"],
                    )
                )
            for rip in resolved_ips[:50]:
                edges.append(
                    RelationshipEdge(
                        source_id=f"ip:{rip.ip}",
                        source_type="ip",
                        target_id=f"asn:{asn_num}",
                        target_type="asn",
                        relation="belongs_to",
                        confidence=0.5,
                        evidence=["asn_enumeration"],
                    )
                )
        return edges[:5000]
