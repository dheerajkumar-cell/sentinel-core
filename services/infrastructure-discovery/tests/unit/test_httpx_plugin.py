"""ProjectDiscovery httpx plugin: binary invocation, JSONL parse, Python fallback."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from app.application.services.orchestrator import InfrastructureOrchestrator
from app.core.config import Settings
from app.infrastructure.plugins.base import PluginContext
from app.infrastructure.plugins.httpx_plugin import (
    HttpxPlugin,
    dedupe_httpx_rows,
    normalize_httpx_row,
    pd_httpx_binary,
    pick_best_httpx_row,
)

HTTPX_JSONL = (
    '{"url":"http://app.example.com","host":"app.example.com","ip":"203.0.113.10",'
    '"port":"80","scheme":"http","status_code":301,"title":"Moved",'
    '"webserver":"nginx","content_length":0,'
    '"chain":[{"url":"http://app.example.com"},{"url":"https://app.example.com"}]}\n'
    '{"url":"https://app.example.com","host":"app.example.com","host_ip":"203.0.113.10",'
    '"port":"443","scheme":"https","status_code":200,"title":"App",'
    '"webserver":"nginx/1.24","tech":["nginx","Ubuntu"],"time":"42ms",'
    '"content_type":"text/html","header":{"server":"nginx/1.24"}}\n'
    '{"url":"https://app.example.com","status_code":200,"failed":false}\n'
    "not-json\n"
)


def _settings() -> Settings:
    return Settings()


def _ctx(**kwargs) -> PluginContext:
    base = dict(
        hostname="app.example.com",
        ips=["203.0.113.10"],
        open_ports=[80, 443],
        http_ports=[80, 443],
    )
    base.update(kwargs)
    return PluginContext(**base)


def test_binary_available_uses_which():
    with patch(
        "app.infrastructure.plugins.httpx_plugin.which",
        return_value="/usr/local/bin/httpx",
    ), patch("builtins.open", create=True) as mock_open:
        mock_open.return_value.__enter__.return_value.read.return_value = b"\x7fE"
        assert pd_httpx_binary() == "/usr/local/bin/httpx"
    with patch("app.infrastructure.plugins.httpx_plugin.which", return_value=None):
        assert pd_httpx_binary() is None


def test_pd_httpx_skips_python_cli_shebang():
    with patch(
        "app.infrastructure.plugins.httpx_plugin.which",
        side_effect=lambda name: "/usr/local/bin/httpx" if name == "httpx" else None,
    ), patch("builtins.open", create=True) as mock_open:
        mock_open.return_value.__enter__.return_value.read.return_value = b"#!"
        assert pd_httpx_binary() is None


def test_normalize_http_row():
    row = {
        "url": "http://app.example.com",
        "host": "app.example.com",
        "a": ["203.0.113.10"],
        "port": 80,
        "scheme": "http",
        "status_code": 200,
        "title": "Hello",
        "webserver": "Apache",
        "tech": ["Apache"],
        "content_length": 12,
        "content_type": "text/html",
    }
    http = normalize_httpx_row(row)["http"]
    assert http["url"] == "http://app.example.com"
    assert http["host"] == "app.example.com"
    assert http["ip"] == "203.0.113.10"
    assert http["port"] == 80
    assert http["scheme"] == "http"
    assert http["status"] == 200
    assert http["title"] == "Hello"
    assert http["server"] == "Apache"
    assert http["https"] is False
    assert http["probe_source"] == "projectdiscovery_httpx"


def test_normalize_https_row_with_tls():
    row = {
        "url": "https://app.example.com",
        "host": "app.example.com",
        "host_ip": "203.0.113.10",
        "port": "443",
        "scheme": "https",
        "status_code": 200,
        "title": "Secure",
        "tls": {"version": "tls13", "cipher": "TLS_AES_128_GCM_SHA256", "subject_cn": "app.example.com"},
    }
    http = normalize_httpx_row(row)["http"]
    assert http["https"] is True
    assert http["port"] == 443
    assert http["scheme"] == "https"
    assert http["tls"]["version"] == "tls13"


def test_normalize_redirect_chain():
    row = {
        "url": "https://app.example.com",
        "status_code": 200,
        "chain": [
            {"url": "http://app.example.com"},
            {"location": "https://app.example.com"},
        ],
    }
    http = normalize_httpx_row(row)["http"]
    assert http["redirects"] == [
        "http://app.example.com",
        "https://app.example.com",
    ]


def test_dedupe_rows_and_pick_best_prefers_https_200():
    rows = dedupe_httpx_rows(
        [
            {"url": "http://app.example.com", "status_code": 301},
            {"url": "https://app.example.com", "status_code": 200},
            {"url": "https://app.example.com", "status_code": 200},
            {"url": "http://app.example.com/x", "failed": True, "status_code": 0},
        ]
    )
    assert [r["url"] for r in rows] == [
        "http://app.example.com",
        "https://app.example.com",
    ]
    best = pick_best_httpx_row(rows)
    assert best["url"] == "https://app.example.com"


def test_candidate_urls_scope_only_discovered_web_ports():
    plugin = HttpxPlugin(_settings())
    urls = plugin._candidate_urls(
        _ctx(open_ports=[22, 80, 3306], http_ports=[80])
    )
    assert urls == ["http://app.example.com"]
    assert all("22" not in u and "3306" not in u for u in urls)


def test_candidate_urls_empty_without_hostname():
    plugin = HttpxPlugin(_settings())
    assert plugin._candidate_urls(_ctx(hostname="")) == []


@pytest.mark.asyncio
async def test_httpx_invokes_pd_binary_with_json_flags():
    plugin = HttpxPlugin(_settings())
    captured: dict = {}

    async def fake_run(args, **kwargs):
        captured["args"] = list(args)
        captured["input"] = kwargs.get("input_text")
        captured["timeout"] = kwargs.get("timeout")
        return 0, HTTPX_JSONL, ""

    with (
        patch(
            "app.infrastructure.plugins.httpx_plugin.pd_httpx_binary",
            return_value="/usr/local/bin/httpx",
        ),
        patch("app.infrastructure.plugins.httpx_plugin.run_cmd", side_effect=fake_run),
    ):
        result = await plugin.execute(_ctx())

    assert captured["args"][0] == "/usr/local/bin/httpx"
    assert "-json" in captured["args"]
    assert "-silent" in captured["args"]
    assert "-disable-update-check" in captured["args"]
    assert "-follow-redirects" in captured["args"]
    assert "-include-chain" in captured["args"]
    assert "-tech-detect" in captured["args"]
    assert captured["timeout"] == _settings().plugin_timeout_seconds
    assert "https://app.example.com" in captured["input"]
    assert "http://app.example.com" in captured["input"]
    http = result.normalized["http"]
    assert http["url"] == "https://app.example.com"
    assert http["status"] == 200
    assert http["title"] == "App"
    assert http["https"] is True
    assert http["server"] == "nginx/1.24"
    assert "nginx" in http["technologies"]
    assert result.error is None


@pytest.mark.asyncio
async def test_timeout_falls_back_to_python_probe():
    plugin = HttpxPlugin(_settings())
    python_http = {
        "http": {
            "url": "https://app.example.com",
            "status": 200,
            "https": True,
            "probe_source": "python_httpx",
        }
    }

    with (
        patch(
            "app.infrastructure.plugins.httpx_plugin.pd_httpx_binary",
            return_value="/usr/local/bin/httpx",
        ),
        patch(
            "app.infrastructure.plugins.httpx_plugin.run_cmd",
            new=AsyncMock(return_value=(124, "", "timeout")),
        ),
        patch.object(plugin, "_python_probe", new=AsyncMock(return_value=python_http)),
    ):
        result = await plugin.execute(_ctx())

    assert result.normalized["http"]["probe_source"] == "python_httpx"
    assert result.error is None


@pytest.mark.asyncio
async def test_binary_failure_falls_back_to_python():
    plugin = HttpxPlugin(_settings())
    python_http = {
        "http": {
            "url": "http://app.example.com",
            "status": 200,
            "https": False,
            "probe_source": "python_httpx",
        }
    }

    with (
        patch(
            "app.infrastructure.plugins.httpx_plugin.pd_httpx_binary",
            return_value="/usr/local/bin/httpx",
        ),
        patch(
            "app.infrastructure.plugins.httpx_plugin.run_cmd",
            new=AsyncMock(side_effect=RuntimeError("httpx crashed")),
        ),
        patch.object(plugin, "_python_probe", new=AsyncMock(return_value=python_http)),
    ):
        result = await plugin.execute(_ctx())

    assert result.normalized["http"]["url"] == "http://app.example.com"
    assert result.error is None


@pytest.mark.asyncio
async def test_missing_binary_uses_python_fallback():
    plugin = HttpxPlugin(_settings())
    python_http = {
        "http": {"url": "https://app.example.com", "status": 200, "probe_source": "python_httpx"}
    }
    python_probe = AsyncMock(return_value=python_http)
    with (
        patch("app.infrastructure.plugins.httpx_plugin.pd_httpx_binary", return_value=None),
        patch.object(plugin, "_python_probe", python_probe),
    ):
        result = await plugin.execute(_ctx())
    python_probe.assert_awaited()
    assert result.normalized["http"]["probe_source"] == "python_httpx"


@pytest.mark.asyncio
async def test_httpx_exception_isolated_by_orchestrator():
    orch = InfrastructureOrchestrator(_settings())
    plugin = HttpxPlugin(_settings())
    meta: dict = {}

    async def boom(_ctx):
        raise RuntimeError("httpx exploded")

    plugin.execute = boom  # type: ignore[method-assign]
    out = await orch._run_plugin(plugin, _ctx(), meta)
    assert out == {}
    assert "httpx exploded" in (meta["httpx"].get("error") or "")


@pytest.mark.asyncio
async def test_httpx_failure_does_not_stop_whatweb_gowitness():
    orch = InfrastructureOrchestrator(_settings())
    called: list[str] = []

    async def fake_run_plugin(self, plugin, ctx, plugin_meta):
        name = plugin.name
        called.append(name)
        if name == "httpx":
            plugin_meta[name] = {"error": "timeout"}
            return {}
        if name in {"masscan", "naabu"}:
            plugin_meta[name] = {}
            return {"ports": [{"port": 443, "protocol": "tcp", "state": "open"}]}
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
        plugin_meta[name] = {}
        return {}

    with patch.object(InfrastructureOrchestrator, "_run_plugin", fake_run_plugin):
        await orch._scan_asset(
            {
                "asset_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "fqdn": "app.example.com",
                "ip": ["203.0.113.10"],
            }
        )

    assert "httpx" in called
    assert "nmap" in called
    # httpx failed so fingerprint/screenshot plugins are skipped by design
    assert "whatweb" not in called
    assert "gowitness" not in called
