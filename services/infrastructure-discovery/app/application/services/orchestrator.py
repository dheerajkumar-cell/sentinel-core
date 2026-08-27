"""Orchestrate plugin pipeline per live/external asset."""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Optional, Union
from uuid import uuid4

from app.application.services.asset_selector import select_scannable_assets
from app.application.services.port_correlation import (
    apply_nmap_confirmation,
    http_ports_from_services,
    merge_port_candidates,
)
from app.application.services.technology_merge import (
    merge_technologies,
    technologies_from_httpx,
    technologies_from_nmap_ports,
)
from app.core.config import Settings
from app.domain.schemas.infrastructure import (
    AssetInfrastructure,
    HttpInfo,
    InfrastructureIntelligenceObject,
    InfrastructureSummary,
    PortInfo,
    ScreenshotInfo,
    ServiceInfo,
    TechnologyInfo,
)
from app.infrastructure.plugins.base import PluginContext
from app.infrastructure.plugins.gowitness_plugin import GowitnessPlugin
from app.infrastructure.plugins.httpx_plugin import HttpxPlugin
from app.infrastructure.plugins.masscan_plugin import MasscanPlugin
from app.infrastructure.plugins.naabu_plugin import NaabuPlugin
from app.infrastructure.plugins.nmap_plugin import NmapPlugin
from app.infrastructure.plugins.registry import build_plugins
from app.infrastructure.plugins.whatweb_plugin import WappalyzerPlugin, WhatWebPlugin
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressCallback = Callable[[dict[str, Any]], Union[Awaitable[None], None]]


class InfrastructureOrchestrator:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def scan(
        self,
        *,
        classification_result: dict[str, Any],
        discovery_result: Optional[dict[str, Any]] = None,
        intelligence_profile: Optional[dict[str, Any]] = None,
        target: Optional[dict[str, Any]] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> InfrastructureIntelligenceObject:
        selected, skipped = select_scannable_assets(
            classification_result,
            discovery_result=discovery_result,
            intelligence_profile=intelligence_profile,
            include_internal=self._settings.include_internal,
            include_dead=self._settings.include_dead,
            max_assets=self._settings.max_assets_per_scan,
        )

        # When the overall scan target is a CIDR, pass it through to Masscan.
        cidrs: list[str] = []
        if target and str(target.get("kind") or "").lower() == "cidr":
            value = str(target.get("value") or "").strip()
            if value:
                cidrs.append(value)

        sem = asyncio.Semaphore(max(1, self._settings.asset_concurrency))
        assets: list[AssetInfrastructure] = list(skipped)
        done = {"n": 0}
        total = max(len(selected), 1)
        screenshot_seen: set[str] = set()

        async def _one(asset_in: dict[str, Any]) -> AssetInfrastructure:
            async with sem:
                out = await self._scan_asset(
                    asset_in, cidrs=cidrs, screenshot_seen=screenshot_seen
                )
                done["n"] += 1
                if on_progress:
                    maybe = on_progress(
                        {
                            "event": "asset_complete",
                            "hostname": out.hostname,
                            "progress": min(0.95, done["n"] / total),
                        }
                    )
                    if hasattr(maybe, "__await__"):
                        await maybe  # type: ignore[misc]
                return out

        if selected:
            results = await asyncio.gather(
                *[_one(a) for a in selected], return_exceptions=True
            )
            for r in results:
                if isinstance(r, AssetInfrastructure):
                    assets.append(r)
                elif isinstance(r, Exception):
                    logger.warning("asset_scan_failed", error=str(r))

        summary = self._build_summary(assets)
        return InfrastructureIntelligenceObject(
            target=target
            or classification_result.get("target")
            or {"value": "unknown", "kind": "domain"},
            scanned_at=datetime.now(timezone.utc),
            summary=summary,
            assets=assets,
            scan_metadata={
                "plugins": [p.name for p in build_plugins(self._settings)],
                "port_scan_mode": self._settings.port_scan_mode,
                "include_internal": self._settings.include_internal,
                "include_dead": self._settings.include_dead,
                "asset_concurrency": self._settings.asset_concurrency,
                "plugin_retries": self._settings.plugin_retries,
            },
            source_refs={
                "has_classification": bool(classification_result),
                "has_discovery": bool(discovery_result),
                "has_intelligence": bool(intelligence_profile),
            },
            pipeline_status={
                "stage": "infrastructure_discovery",
                "status": "completed",
                "next_stage": "vulnerability_intelligence",
                "assets_scanned": summary.assets_scanned,
            },
        )

    async def _run_plugin(
        self, plugin: Any, ctx: PluginContext, plugin_meta: dict[str, Any]
    ) -> dict[str, Any]:
        """Run initialize -> execute -> normalize -> cleanup for one plugin."""
        try:
            await plugin.initialize(ctx)
            raw = await plugin.execute(ctx)
            normalized = plugin.normalize(raw)
            await plugin.cleanup()
            plugin_meta[plugin.name] = {
                "skipped": raw.skipped,
                "skipped_reason": raw.skipped_reason,
                "error": raw.error,
            }
            if raw.skipped or raw.error:
                return {}
            return normalized
        except Exception as exc:  # noqa: BLE001
            plugin_meta[plugin.name] = {"error": str(exc)[:300]}
            logger.warning(
                "plugin_failed", plugin=plugin.name, hostname=ctx.hostname, error=str(exc)
            )
            return {}

    async def _scan_asset(
        self,
        asset_in: dict[str, Any],
        *,
        cidrs: Optional[list[str]] = None,
        screenshot_seen: Optional[set[str]] = None,
    ) -> AssetInfrastructure:
        hostname = str(asset_in.get("fqdn") or asset_in.get("hostname") or "")
        ips = [str(x) for x in (asset_in.get("ip") or []) if x]
        asset_id = str(asset_in.get("asset_id") or uuid4())
        plugin_meta: dict[str, Any] = {}
        ports: list[PortInfo] = []
        http: Optional[HttpInfo] = None
        os_name: Optional[str] = None
        technologies: list[TechnologyInfo] = []
        screenshots: list[ScreenshotInfo] = []

        ctx = PluginContext(
            hostname=hostname,
            ips=ips,
            open_ports=[],
            http_ports=[],
            cidrs=list(cidrs or []),
            settings={"screenshot_seen": screenshot_seen if screenshot_seen is not None else set()},
            work_dir=self._settings.screenshot_dir,
        )

        # Step 1 + 2: Masscan and Naabu run concurrently against the asset.
        masscan_plugin = MasscanPlugin(self._settings)
        naabu_plugin = NaabuPlugin(self._settings)
        masscan_norm, naabu_norm = await asyncio.gather(
            self._run_plugin(masscan_plugin, ctx, plugin_meta),
            self._run_plugin(naabu_plugin, ctx, plugin_meta),
        )

        # Step 3: Port correlation — merge candidates, track scanner_sources
        # and confidence. Never exposes raw Masscan/Naabu payloads.
        ports = merge_port_candidates(
            masscan_ports=masscan_norm.get("ports") or [],
            naabu_ports=naabu_norm.get("ports") or [],
        )
        ctx.open_ports = [p.port for p in ports]

        # Step 4: Nmap deep service detection — ONLY against the merged,
        # already-confirmed port list (never a blind full-port scan).
        if ctx.open_ports:
            nmap_norm = await self._run_plugin(NmapPlugin(self._settings), ctx, plugin_meta)
            nmap_ports = nmap_norm.get("ports") or []
            if nmap_ports:
                ports = apply_nmap_confirmation(ports, nmap_ports)
                ctx.open_ports = [p.port for p in ports if p.state == "open"]
            if nmap_norm.get("operating_system"):
                os_name = str(nmap_norm["operating_system"])
        else:
            plugin_meta["nmap"] = {
                "skipped": True,
                "skipped_reason": "no confirmed open ports from masscan/naabu correlation",
            }

        # Gate HTTPX to HTTP/HTTPS-like services only.
        ctx.http_ports = http_ports_from_services(ports)
        if not ctx.http_ports and not ports:
            # No ports discovered at all — best-effort classic web ports.
            ctx.http_ports = [80, 443]

        # Step 5: HTTPX — only against HTTP/HTTPS candidate ports.
        if ctx.http_ports:
            httpx_norm = await self._run_plugin(
                HttpxPlugin(self._settings), ctx, plugin_meta
            )
            http_raw = httpx_norm.get("http")
            if http_raw:
                http = HttpInfo.model_validate(http_raw)
                ctx.settings["http"] = http.model_dump(mode="json")
                ctx.settings["http_url"] = http.url
        else:
            plugin_meta["httpx"] = {
                "skipped": True,
                "skipped_reason": "no HTTP/HTTPS services among open ports",
            }

        # Steps 6 + 7: WhatWeb/Wappalyzer fingerprinting and Gowitness
        # screenshots ONLY run once HTTPX has confirmed a live HTTP(S) service.
        whatweb_techs: list[Any] = []
        wappalyzer_techs: list[Any] = []
        if http and http.url:
            whatweb_norm = await self._run_plugin(
                WhatWebPlugin(self._settings), ctx, plugin_meta
            )
            whatweb_techs = list(whatweb_norm.get("technologies") or [])

            wappalyzer_norm = await self._run_plugin(
                WappalyzerPlugin(), ctx, plugin_meta
            )
            wappalyzer_techs = list(wappalyzer_norm.get("technologies") or [])

            gowitness_norm = await self._run_plugin(
                GowitnessPlugin(self._settings), ctx, plugin_meta
            )
            for s in gowitness_norm.get("screenshots") or []:
                screenshots.append(ScreenshotInfo.model_validate(s))
        else:
            skip_reason = "httpx did not succeed (no live HTTP/HTTPS service)"
            plugin_meta["whatweb"] = {"skipped": True, "skipped_reason": skip_reason}
            plugin_meta["wappalyzer"] = {"skipped": True, "skipped_reason": skip_reason}
            plugin_meta["gowitness"] = {"skipped": True, "skipped_reason": skip_reason}

        # Merge + dedupe Nmap service hints, httpx tech, and WhatWeb/Wappalyzer.
        # If WhatWeb fails/times out it contributes [] and httpx/nmap hints remain.
        httpx_techs = (
            technologies_from_httpx(
                tech_names=http.technologies if http else None,
                server=http.server if http else None,
            )
            if http
            else []
        )
        technologies = merge_technologies(
            technologies_from_nmap_ports(ports),
            whatweb_techs,
            wappalyzer_techs,
            httpx_techs,
        )

        services = [
            ServiceInfo(
                port=p.port,
                protocol=p.protocol,
                service=p.service,
                version=p.version,
                tls=p.tls,
                confidence=p.confidence,
            )
            for p in ports
            if p.service or p.state == "open"
        ]

        return AssetInfrastructure(
            asset_id=asset_id,
            asset=hostname,
            hostname=hostname,
            ip=ips,
            ports=ports,
            services=services,
            http=http,
            operating_system=os_name,
            technologies=technologies,
            screenshots=screenshots,
            scan_metadata={"plugins": plugin_meta},
        )

    def _build_summary(
        self, assets: list[AssetInfrastructure]
    ) -> InfrastructureSummary:
        scanned = [a for a in assets if not a.skipped]
        skipped = [a for a in assets if a.skipped]
        open_ports = sum(1 for a in scanned for p in a.ports if p.state == "open")
        services = sum(1 for a in scanned for p in a.ports if p.service)
        http_n = sum(1 for a in scanned if a.http and a.http.status)
        https_n = sum(1 for a in scanned if a.http and a.http.https)
        screenshot_n = sum(len(a.screenshots) for a in scanned)

        port_counter: Counter[int] = Counter()
        service_counter: Counter[str] = Counter()
        tech_counter: Counter[str] = Counter()
        os_counter: Counter[str] = Counter()
        web_server_counter: Counter[str] = Counter()
        framework_counter: Counter[str] = Counter()
        for a in scanned:
            for p in a.ports:
                if p.state == "open":
                    port_counter[p.port] += 1
                if p.service:
                    service_counter[p.service] += 1
            for t in a.technologies:
                tech_counter[t.name] += 1
                categories = [c.lower() for c in (t.categories or [])]
                if "web server" in categories or "web servers" in categories:
                    web_server_counter[t.name] += 1
                if "framework" in categories or "frameworks" in categories:
                    framework_counter[t.name] += 1
            if a.operating_system:
                os_counter[a.operating_system] += 1
            if a.http and a.http.server:
                web_server_counter[a.http.server.split("/")[0]] += 1

        total_live = len(scanned) + len(
            [a for a in skipped if "dead" not in (a.skipped_reason or "").lower()]
        )

        return InfrastructureSummary(
            total_hosts=len(assets),
            total_live_hosts=total_live,
            total_live_assets=total_live,
            assets_scanned=len(scanned),
            assets_skipped=len(skipped),
            total_open_ports=open_ports,
            open_ports=open_ports,
            services=services,
            http_services=http_n,
            https_services=https_n,
            screenshots=screenshot_n,
            top_technologies=[
                {"name": n, "count": c} for n, c in tech_counter.most_common(10)
            ],
            operating_systems=[
                {"name": n, "count": c} for n, c in os_counter.most_common(10)
            ],
            most_common_ports=[
                {"port": p, "count": c} for p, c in port_counter.most_common(10)
            ],
            most_common_services=[
                {"name": n, "count": c} for n, c in service_counter.most_common(10)
            ],
            most_common_technologies=[
                {"name": n, "count": c} for n, c in tech_counter.most_common(10)
            ],
            top_web_servers=[
                {"name": n, "count": c} for n, c in web_server_counter.most_common(10)
            ],
            top_frameworks=[
                {"name": n, "count": c} for n, c in framework_counter.most_common(10)
            ],
        )
