"""WhatWeb plugin: invocation, JSON parse, normalize, scope, isolation."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from app.application.services.orchestrator import InfrastructureOrchestrator
from app.application.services.technology_merge import (
    merge_technologies,
    technologies_from_httpx,
    technologies_from_nmap_ports,
)
from app.core.config import Settings
from app.domain.schemas.infrastructure import PortInfo, TechnologyInfo
from app.infrastructure.plugins.base import PluginContext
from app.infrastructure.plugins.whatweb_plugin import (
    WhatWebPlugin,
    authorized_whatweb_url,
    parse_whatweb_json,
)

WHATWEB_JSON = """
[
  {
    "target": "https://app.example.com",
    "http_status": 200,
    "plugins": {
      "Title": {"string": ["App"]},
      "Country": {"string": ["UNITED STATES"], "module": ["US"]},
      "HTTPServer": {"string": ["nginx"], "version": ["1.24.0"], "certainty": 100},
      "WordPress": {"version": ["6.4.1"], "certainty": 90, "category": ["CMS"]},
      "PHP": {"version": ["8.2"], "certainty": 75}
    }
  }
]
"""


def _settings() -> Settings:
    return Settings()


def _ctx(**kwargs) -> PluginContext:
    base = dict(
        hostname="app.example.com",
        ips=["93.184.216.34"],
        open_ports=[443],
        http_ports=[443],
        settings={
            "http_url": "https://app.example.com",
            "http": {
                "url": "https://app.example.com",
                "status": 200,
                "server": "nginx/1.24",
                "technologies": ["nginx", "Ubuntu"],
                "headers": {"server": "nginx/1.24"},
            },
        },
        work_dir="/tmp",
    )
    base.update(kwargs)
    return PluginContext(**base)


def test_parse_whatweb_json_extracts_technologies():
    techs = parse_whatweb_json(WHATWEB_JSON)
    names = {t["name"] for t in techs}
    assert "HTTPServer" in names
    assert "WordPress" in names
    assert "PHP" in names
    assert "Title" not in names
    assert "Country" not in names
    wp = next(t for t in techs if t["name"] == "WordPress")
    assert wp["version"] == "6.4.1"
    assert wp["source"] == "whatweb"
    assert wp["confidence"] == 0.9
    assert "CMS" in wp["categories"]


def test_parse_whatweb_jsonl():
    line = (
        '{"target":"http://x","plugins":{"Apache":{"version":["2.4.57"],"certainty":100}}}'
    )
    techs = parse_whatweb_json(line)
    assert len(techs) == 1
    assert techs[0]["name"] == "Apache"
    assert techs[0]["version"] == "2.4.57"


def test_authorized_url_requires_httpx_url_and_matching_host():
    ctx = _ctx()
    assert authorized_whatweb_url(ctx) == "https://app.example.com"

    bad = _ctx(settings={"http_url": "https://evil.example.net"})
    assert authorized_whatweb_url(bad) is None

    missing = _ctx(settings={})
    assert authorized_whatweb_url(missing) is None

    ftp = _ctx(settings={"http_url": "ftp://app.example.com"})
    assert authorized_whatweb_url(ftp) is None


def test_merge_dedupes_nmap_httpx_whatweb_prefers_version_and_rank():
    nmap = technologies_from_nmap_ports(
        [
            PortInfo(
                port=443,
                protocol="tcp",
                state="open",
                service="https",
                version="nginx",
                confidence=0.6,
            )
        ]
    )
    httpx = technologies_from_httpx(
        tech_names=["nginx", "Ubuntu"], server="nginx/1.24.0"
    )
    whatweb = [
        {
            "name": "nginx",
            "version": "1.24.0",
            "confidence": 0.95,
            "categories": ["Web Server"],
            "source": "whatweb",
        },
        {
            "name": "WordPress",
            "version": "6.4",
            "confidence": 0.9,
            "categories": ["CMS"],
            "source": "whatweb",
        },
    ]
    merged = merge_technologies(nmap, whatweb, httpx)
    by_name = {t.name.lower(): t for t in merged}
    assert by_name["nginx"].source == "whatweb"
    assert by_name["nginx"].version == "1.24.0"
    assert by_name["wordpress"].source == "whatweb"
    assert "ubuntu" in by_name
    assert "https" in by_name  # nmap service retained when unique


WHATWEB_JSON_HTTP = """
[{"target":"http://app.example.com","http_status":200,"plugins":{"Apache":{"version":["2.4.57"],"certainty":100}}}]
"""


@pytest.mark.asyncio
async def test_whatweb_invocation_https_target():
    plugin = WhatWebPlugin(_settings())
    with patch(
        "app.infrastructure.plugins.whatweb_plugin.which", return_value="/usr/bin/whatweb"
    ), patch(
        "app.infrastructure.plugins.whatweb_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(0, WHATWEB_JSON, ""),
    ) as run_cmd:
        result = await plugin.execute(_ctx())
    run_cmd.assert_awaited()
    args = run_cmd.await_args.args[0]
    assert args[0] == "/usr/bin/whatweb"
    assert "--log-json=-" in args
    assert "-a" in args
    assert "--no-errors" in args
    assert args[-1] == "https://app.example.com"
    assert result.error is None
    names = {t["name"] for t in result.normalized["technologies"]}
    assert "WordPress" in names


@pytest.mark.asyncio
async def test_whatweb_invocation_http_target():
    plugin = WhatWebPlugin(_settings())
    ctx = _ctx(
        open_ports=[80],
        http_ports=[80],
        settings={
            "http_url": "http://app.example.com",
            "http": {
                "url": "http://app.example.com",
                "https": False,
                "status": 200,
                "server": "Apache/2.4.57",
                "technologies": ["Apache"],
            },
        },
    )
    with patch(
        "app.infrastructure.plugins.whatweb_plugin.which", return_value="/usr/bin/whatweb"
    ), patch(
        "app.infrastructure.plugins.whatweb_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(0, WHATWEB_JSON_HTTP, ""),
    ) as run_cmd:
        result = await plugin.execute(ctx)
    args = run_cmd.await_args.args[0]
    assert args[-1] == "http://app.example.com"
    assert args[-1].startswith("http://")
    assert not args[-1].startswith("https://")
    techs = result.normalized["technologies"]
    assert techs[0]["name"] == "Apache"
    assert techs[0]["version"] == "2.4.57"


def test_authorized_http_and_https_urls():
    https_ctx = _ctx()
    assert authorized_whatweb_url(https_ctx) == "https://app.example.com"
    http_ctx = _ctx(settings={"http_url": "http://app.example.com"})
    assert authorized_whatweb_url(http_ctx) == "http://app.example.com"


@pytest.mark.asyncio
async def test_whatweb_timeout_returns_empty_keeps_pipeline_data():
    plugin = WhatWebPlugin(_settings())
    with patch(
        "app.infrastructure.plugins.whatweb_plugin.which", return_value="/usr/bin/whatweb"
    ), patch(
        "app.infrastructure.plugins.whatweb_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(124, "", "timeout"),
    ):
        result = await plugin.execute(_ctx())
    assert result.error == "timeout"
    assert result.normalized["technologies"] == []


@pytest.mark.asyncio
async def test_whatweb_crash_empty_techs_not_skipped():
    plugin = WhatWebPlugin(_settings())
    with patch(
        "app.infrastructure.plugins.whatweb_plugin.which", return_value="/usr/bin/whatweb"
    ), patch(
        "app.infrastructure.plugins.whatweb_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(2, "", "segfault"),
    ):
        result = await plugin.execute(_ctx())
    assert result.error
    assert result.normalized["technologies"] == []
    assert result.skipped is False


@pytest.mark.asyncio
async def test_whatweb_missing_binary_does_not_invent_urls():
    """Binary missing: heuristic only from existing httpx context; no crawl."""
    plugin = WhatWebPlugin(_settings())
    with patch(
        "app.infrastructure.plugins.whatweb_plugin.which", return_value=None
    ), patch(
        "app.infrastructure.plugins.whatweb_plugin.run_cmd",
        new_callable=AsyncMock,
    ) as run_cmd:
        result = await plugin.execute(_ctx())
    run_cmd.assert_not_awaited()
    assert result.error is None
    assert result.skipped is False
    sources = {t["source"] for t in result.normalized["technologies"]}
    assert "header-heuristic" in sources


@pytest.mark.asyncio
async def test_whatweb_skips_without_authorized_url():
    plugin = WhatWebPlugin(_settings())
    result = await plugin.execute(_ctx(settings={}))
    assert result.skipped is True
    assert "authorized" in (result.skipped_reason or "")


@pytest.mark.asyncio
async def test_whatweb_exception_isolated_by_orchestrator():
    orch = InfrastructureOrchestrator(_settings())
    plugin = WhatWebPlugin(_settings())

    async def boom(_ctx):
        raise RuntimeError("whatweb exploded")

    plugin.execute = boom  # type: ignore[method-assign]
    meta: dict = {}
    out = await orch._run_plugin(plugin, _ctx(), meta)
    assert out == {}
    assert "whatweb exploded" in (meta["whatweb"].get("error") or "")


@pytest.mark.asyncio
async def test_whatweb_failure_preserves_httpx_technologies():
    orch = InfrastructureOrchestrator(_settings())

    async def fake_run_plugin(self, plugin, ctx, plugin_meta):
        name = plugin.name
        if name in {"masscan", "naabu"}:
            plugin_meta[name] = {}
            return {
                "ports": [
                    {"port": 443, "protocol": "tcp", "state": "open", "service": "https"}
                ]
            }
        if name == "nmap":
            plugin_meta[name] = {}
            return {
                "ports": [
                    {
                        "port": 443,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "https",
                        "version": "nginx",
                        "tls": True,
                    }
                ]
            }
        if name == "httpx":
            plugin_meta[name] = {}
            return {
                "http": {
                    "url": "https://app.example.com",
                    "https": True,
                    "status": 200,
                    "server": "nginx/1.24",
                    "technologies": ["nginx", "Ubuntu"],
                }
            }
        if name == "whatweb":
            plugin_meta[name] = {"error": "timeout"}
            return {}
        plugin_meta[name] = {"skipped": True}
        return {}

    with patch.object(InfrastructureOrchestrator, "_run_plugin", fake_run_plugin):
        asset = await orch._scan_asset(
            {
                "asset_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "fqdn": "app.example.com",
                "ip": ["93.184.216.34"],
            }
        )

    names = {t.name.lower() for t in asset.technologies}
    assert "nginx" in names or "ubuntu" in names
    assert "https" in names  # nmap service
    sources = {t.source for t in asset.technologies}
    assert "httpx" in sources or "server-header" in sources or "nmap" in sources


@pytest.mark.asyncio
async def test_scope_no_httpx_skips_whatweb_entirely():
    orch = InfrastructureOrchestrator(_settings())
    called: list[str] = []

    async def fake_run_plugin(self, plugin, ctx, plugin_meta):
        name = plugin.name
        called.append(name)
        if name in {"masscan", "naabu"}:
            plugin_meta[name] = {}
            return {"ports": [{"port": 22, "protocol": "tcp", "state": "open"}]}
        if name == "nmap":
            plugin_meta[name] = {}
            return {
                "ports": [
                    {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"}
                ]
            }
        # httpx skipped / empty — no live HTTP
        plugin_meta[name] = {"skipped": True}
        return {}

    with patch.object(InfrastructureOrchestrator, "_run_plugin", fake_run_plugin):
        asset = await orch._scan_asset(
            {
                "asset_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "fqdn": "ssh.example.com",
                "ip": ["1.1.1.1"],
            }
        )

    assert "whatweb" not in called
    assert (asset.scan_metadata or {}).get("plugins", {}).get("whatweb", {}).get(
        "skipped"
    )


def test_merge_preserves_httpx_when_whatweb_empty():
    httpx = [TechnologyInfo(name="nginx", confidence=0.5, source="httpx")]
    merged = merge_technologies([], [], httpx)
    assert len(merged) == 1
    assert merged[0].source == "httpx"
