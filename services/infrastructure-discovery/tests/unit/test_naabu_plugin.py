"""Naabu plugin: real binary invocation, JSON parsing, timeout, isolation."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from app.application.services.orchestrator import InfrastructureOrchestrator
from app.core.config import Settings
from app.infrastructure.plugins.base import PluginContext
from app.infrastructure.plugins.naabu_plugin import NaabuPlugin

NAABU_NDJSON = (
    '{"host":"app.example.com","ip":"203.0.113.10","port":80,"protocol":"tcp"}\n'
    '{"host":"app.example.com","ip":"203.0.113.10","port":443,"protocol":"tcp"}\n'
    '{"host":"app.example.com","ip":"203.0.113.10","port":80,"protocol":"tcp"}\n'
    "not-json\n"
)


def _settings() -> Settings:
    return Settings()


def _ctx() -> PluginContext:
    return PluginContext(hostname="app.example.com", ips=["203.0.113.10"])


@pytest.mark.asyncio
async def test_naabu_invokes_real_binary_on_path():
    plugin = NaabuPlugin(_settings())
    captured: list[list[str]] = []

    async def fake_run_cmd(args, **kwargs):
        captured.append(list(args))
        return 0, NAABU_NDJSON, ""

    with (
        patch("app.infrastructure.plugins.naabu_plugin.which", return_value="/usr/local/bin/naabu"),
        patch("app.infrastructure.plugins.naabu_plugin.run_cmd", side_effect=fake_run_cmd),
    ):
        result = await plugin.execute(_ctx())

    assert result.skipped is False
    assert result.error is None
    assert captured, "naabu binary was never invoked"
    args = captured[0]
    assert args[0] == "/usr/local/bin/naabu"
    assert "-json" in args
    assert "-host" in args
    assert "app.example.com,203.0.113.10" in args
    assert "-disable-update-check" in args
    assert "-scan-type" in args
    assert "connect" in args
    assert "-silent" in args


@pytest.mark.asyncio
async def test_naabu_parses_json_lines_and_dedupes_ports():
    plugin = NaabuPlugin(_settings())

    with (
        patch("app.infrastructure.plugins.naabu_plugin.which", return_value="/usr/local/bin/naabu"),
        patch(
            "app.infrastructure.plugins.naabu_plugin.run_cmd",
            new=AsyncMock(return_value=(0, NAABU_NDJSON, "")),
        ),
    ):
        result = await plugin.execute(_ctx())

    ports = result.normalized["ports"]
    assert [p["port"] for p in ports] == [80, 443]
    assert all(p["state"] == "open" for p in ports)
    assert all(p["protocol"] == "tcp" for p in ports)
    assert result.normalized["open_ports"] == [80, 443]
    assert "stdout" not in result.normalized
    assert "raw" not in result.normalized


@pytest.mark.asyncio
async def test_naabu_timeout_sets_error_without_raising():
    plugin = NaabuPlugin(_settings())

    with (
        patch("app.infrastructure.plugins.naabu_plugin.which", return_value="/usr/local/bin/naabu"),
        patch(
            "app.infrastructure.plugins.naabu_plugin.run_cmd",
            new=AsyncMock(return_value=(124, "", "timeout")),
        ),
    ):
        result = await plugin.execute(_ctx())

    assert result.skipped is False
    assert result.error == "timeout"
    assert result.normalized == {}


@pytest.mark.asyncio
async def test_naabu_run_cmd_receives_plugin_timeout():
    settings = Settings()
    plugin = NaabuPlugin(settings)
    kwargs_seen: dict = {}

    async def fake_run_cmd(args, **kwargs):
        kwargs_seen.update(kwargs)
        return 0, "", ""

    with (
        patch("app.infrastructure.plugins.naabu_plugin.which", return_value="/usr/local/bin/naabu"),
        patch("app.infrastructure.plugins.naabu_plugin.run_cmd", side_effect=fake_run_cmd),
    ):
        await plugin.execute(_ctx())

    assert kwargs_seen["timeout"] == settings.plugin_timeout_seconds


@pytest.mark.asyncio
async def test_naabu_exception_is_isolated_by_orchestrator():
    orch = InfrastructureOrchestrator(_settings())
    plugin = NaabuPlugin(_settings())
    meta: dict = {}

    async def boom(_ctx):
        raise RuntimeError("naabu crashed")

    plugin.execute = boom  # type: ignore[method-assign]
    out = await orch._run_plugin(plugin, _ctx(), meta)
    assert out == {}
    assert "naabu crashed" in (meta["naabu"].get("error") or "")


@pytest.mark.asyncio
async def test_naabu_failure_does_not_stop_nmap_httpx_whatweb_gowitness():
    orch = InfrastructureOrchestrator(_settings())
    called: list[str] = []

    async def fake_run_plugin(self, plugin, ctx, plugin_meta):
        name = plugin.name
        called.append(name)
        if name == "naabu":
            plugin_meta[name] = {"error": "timeout"}
            return {}
        if name == "masscan":
            plugin_meta[name] = {}
            return {"ports": [{"port": 443, "protocol": "tcp"}]}
        if name == "nmap":
            plugin_meta[name] = {}
            return {
                "ports": [
                    {
                        "port": 443,
                        "protocol": "tcp",
                        "service": "https",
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
                    "title": "ok",
                }
            }
        plugin_meta[name] = {}
        return {}

    with patch.object(InfrastructureOrchestrator, "_run_plugin", fake_run_plugin):
        asset = await orch._scan_asset(
            {
                "asset_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "fqdn": "app.example.com",
                "ip": ["203.0.113.10"],
            }
        )

    assert "naabu" in called
    assert "nmap" in called
    assert "httpx" in called
    assert "whatweb" in called
    assert "gowitness" in called
    assert any(p.port == 443 for p in asset.ports)
    assert asset.http is not None
    assert asset.http.url == "https://app.example.com"
