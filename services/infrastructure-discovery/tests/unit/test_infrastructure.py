"""Unit tests for infrastructure discovery selection + normalization."""

from __future__ import annotations

from app.application.services.asset_selector import select_scannable_assets
from app.application.services.orchestrator import InfrastructureOrchestrator
from app.application.services.port_correlation import (
    apply_nmap_confirmation,
    http_ports_from_services,
    merge_port_candidates,
)
from app.core.config import Settings
from app.domain.schemas.infrastructure import PortInfo
from app.infrastructure.plugins.httpx_plugin import HttpxPlugin
from app.infrastructure.plugins.masscan_plugin import MasscanPlugin
from app.infrastructure.plugins.naabu_plugin import NaabuPlugin


def test_select_only_live_external():
    classification = {
        "assets": [
            {
                "asset_id": "1",
                "fqdn": "www.example.com",
                "ip": ["93.184.216.34"],
                "asset_state": "Live",
                "exposure": "External",
            },
            {
                "asset_id": "2",
                "fqdn": "intranet.example.com",
                "ip": ["10.0.0.5"],
                "asset_state": "Live",
                "exposure": "Internal",
            },
            {
                "asset_id": "3",
                "fqdn": "dead.example.com",
                "ip": [],
                "asset_state": "Dead",
                "exposure": "External",
            },
        ]
    }
    selected, skipped = select_scannable_assets(classification)
    assert len(selected) == 1
    assert selected[0]["fqdn"] == "www.example.com"
    assert len(skipped) == 2
    assert all(s.skipped for s in skipped)


def test_include_internal_flag():
    classification = {
        "assets": [
            {
                "fqdn": "intranet.example.com",
                "ip": ["10.0.0.5"],
                "asset_state": "Live",
                "exposure": "Internal",
            }
        ]
    }
    selected, skipped = select_scannable_assets(
        classification, include_internal=True
    )
    assert len(selected) == 1
    assert skipped == []


def test_select_uses_internet_reachable_flag_over_exposure():
    classification = {
        "assets": [
            {
                "fqdn": "reachable.example.com",
                "ip": ["1.2.3.4"],
                "asset_state": "Live",
                "exposure": "Unknown",
                "internet_reachable": True,
            },
            {
                "fqdn": "blocked.example.com",
                "ip": ["1.2.3.5"],
                "asset_state": "Live",
                "exposure": "External",
                "internet_reachable": False,
            },
        ]
    }
    selected, skipped = select_scannable_assets(classification)
    assert [a["fqdn"] for a in selected] == ["reachable.example.com"]
    assert len(skipped) == 1
    assert skipped[0].hostname == "blocked.example.com"


def test_enrich_ips_from_discovery_ipv4_and_ipv6():
    classification = {
        "assets": [
            {
                "fqdn": "www.example.com",
                "ip": ["93.184.216.34"],
                "asset_state": "Live",
                "exposure": "External",
            }
        ]
    }
    discovery = {
        "subdomains": [
            {
                "fqdn": "www.example.com",
                "resolved_ips": ["93.184.216.34"],
                "ipv6": ["2606:2800:220:1:248:1893:25c8:1946"],
            }
        ]
    }
    selected, _ = select_scannable_assets(classification, discovery_result=discovery)
    assert "93.184.216.34" in selected[0]["ip"]
    assert "2606:2800:220:1:248:1893:25c8:1946" in selected[0]["ip"]


def test_portinfo_normalization():
    p = PortInfo(port=443, protocol="tcp", state="open", service="https", version="nginx 1.18")
    assert p.port == 443
    assert p.service == "https"


def test_naabu_skips_without_binary():
    import asyncio

    plugin = NaabuPlugin(Settings())
    from app.infrastructure.plugins.base import PluginContext

    result = asyncio.run(
        plugin.execute(PluginContext(hostname="example.com", ips=["1.1.1.1"]))
    )
    assert result.skipped is True
    assert "naabu" in (result.skipped_reason or "")


def test_masscan_skips_without_binary():
    import asyncio

    plugin = MasscanPlugin(Settings())
    from app.infrastructure.plugins.base import PluginContext

    result = asyncio.run(
        plugin.execute(PluginContext(hostname="example.com", ips=["1.1.1.1"]))
    )
    assert result.skipped is True
    assert "masscan" in (result.skipped_reason or "")


def test_masscan_skips_without_resolved_ip():
    import asyncio

    from unittest.mock import patch

    plugin = MasscanPlugin(Settings())
    from app.infrastructure.plugins.base import PluginContext

    with patch("app.infrastructure.plugins.masscan_plugin.which", return_value="/usr/bin/masscan"):
        result = asyncio.run(
            plugin.execute(PluginContext(hostname="example.com", ips=[]))
        )
    assert result.skipped is True
    assert "IP" in (result.skipped_reason or "") or "CIDR" in (result.skipped_reason or "")


def test_masscan_targets_include_cidrs_and_ips():
    plugin = MasscanPlugin(Settings())
    from app.infrastructure.plugins.base import PluginContext

    targets = plugin._targets(
        PluginContext(
            hostname="example.com",
            ips=["1.1.1.1", "2.2.2.2"],
            cidrs=["10.0.0.0/24"],
        )
    )
    assert targets == ["10.0.0.0/24", "1.1.1.1", "2.2.2.2"]


def test_merge_port_candidates_tracks_sources_and_confidence():
    merged = merge_port_candidates(
        masscan_ports=[{"port": 443, "protocol": "tcp"}, {"port": 8080, "protocol": "tcp"}],
        naabu_ports=[{"port": 443, "protocol": "tcp"}, {"port": 22, "protocol": "tcp"}],
    )
    by_port = {p.port: p for p in merged}
    assert set(by_port) == {22, 443, 8080}
    assert sorted(by_port[443].scanner_sources) == ["Masscan", "Naabu"]
    assert by_port[443].confidence == 0.99
    assert by_port[8080].scanner_sources == ["Masscan"]
    assert by_port[8080].confidence == 0.7
    assert by_port[22].scanner_sources == ["Naabu"]


def test_apply_nmap_confirmation_boosts_confidence():
    merged = merge_port_candidates(
        masscan_ports=[{"port": 443, "protocol": "tcp"}],
        naabu_ports=[{"port": 443, "protocol": "tcp"}],
    )
    enriched = apply_nmap_confirmation(
        merged,
        [{"port": 443, "protocol": "tcp", "service": "https", "version": "nginx 1.18", "tls": True}],
    )
    port = next(p for p in enriched if p.port == 443)
    assert port.confidence == 1.0
    assert port.service == "https"
    assert "Nmap" in port.scanner_sources
    assert "Masscan" in port.scanner_sources
    assert "Naabu" in port.scanner_sources


def test_http_ports_from_services_gates_non_web():
    ports = [
        PortInfo(port=22, state="open", service="ssh", scanner_sources=["Naabu"], confidence=0.7),
        PortInfo(port=443, state="open", service="https", tls=True, scanner_sources=["Masscan"], confidence=0.7),
        PortInfo(port=3306, state="open", service="mysql", scanner_sources=["Naabu"], confidence=0.7),
    ]
    assert http_ports_from_services(ports) == [443]


def test_httpx_candidate_urls():
    plugin = HttpxPlugin(Settings())
    from app.infrastructure.plugins.base import PluginContext

    urls = plugin._candidate_urls(
        PluginContext(hostname="example.com", ips=["1.1.1.1"], open_ports=[80, 443])
    )
    assert "http://example.com" in urls
    assert "https://example.com" in urls


def test_httpx_prefers_http_ports_over_open_ports():
    plugin = HttpxPlugin(Settings())
    from app.infrastructure.plugins.base import PluginContext

    urls = plugin._candidate_urls(
        PluginContext(
            hostname="example.com",
            ips=["1.1.1.1"],
            open_ports=[22, 443, 3306],
            http_ports=[443],
        )
    )
    assert urls == ["https://example.com"]


def test_orchestrator_summary_empty_scan():
    import asyncio

    orch = InfrastructureOrchestrator(Settings())
    result = asyncio.run(
        orch.scan(
            classification_result={
                "target": {"value": "example.com", "kind": "domain"},
                "assets": [
                    {
                        "fqdn": "dead.example.com",
                        "ip": [],
                        "asset_state": "Dead",
                        "exposure": "External",
                    }
                ],
            }
        )
    )
    assert result.object_type == "infrastructure_intelligence"
    assert result.summary.assets_scanned == 0
    assert result.summary.assets_skipped == 1
    assert result.pipeline_status["next_stage"] == "vulnerability_intelligence"
