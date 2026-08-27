"""Gowitness plugin: invocation, scope, metadata, dedupe, isolation."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from app.application.services.orchestrator import InfrastructureOrchestrator
from app.core.config import Settings
from app.infrastructure.plugins.base import PluginContext
from app.infrastructure.plugins.gowitness_plugin import (
    GowitnessPlugin,
    authorized_gowitness_url,
    build_screenshot_record,
    normalize_screenshot_url,
    screenshot_reference,
)


def _settings(tmp_path: Path | None = None) -> Settings:
    if tmp_path is None:
        return Settings()
    return Settings(screenshot_dir=str(tmp_path))


def _ctx(**kwargs) -> PluginContext:
    base = dict(
        hostname="app.example.com",
        ips=["93.184.216.34"],
        open_ports=[443],
        http_ports=[443],
        settings={
            "http_url": "https://app.example.com",
            "http": {"url": "https://app.example.com", "https": True, "status": 200},
            "screenshot_seen": set(),
        },
        work_dir="/tmp",
    )
    base.update(kwargs)
    return PluginContext(**base)


def test_authorized_url_http_and_https_and_rejects_out_of_scope():
    assert authorized_gowitness_url(_ctx()) == "https://app.example.com"
    http_ctx = _ctx(settings={"http_url": "http://app.example.com"})
    assert authorized_gowitness_url(http_ctx) == "http://app.example.com"
    assert authorized_gowitness_url(_ctx(settings={})) is None
    assert (
        authorized_gowitness_url(_ctx(settings={"http_url": "https://evil.example.net"}))
        is None
    )
    assert (
        authorized_gowitness_url(_ctx(settings={"http_url": "ftp://app.example.com"}))
        is None
    )


def test_normalize_dedupes_trailing_slash_and_default_port():
    assert normalize_screenshot_url("https://APP.example.com/") == "https://app.example.com"
    assert (
        normalize_screenshot_url("https://app.example.com:443/login/")
        == "https://app.example.com/login"
    )
    assert (
        normalize_screenshot_url("http://app.example.com:80")
        == "http://app.example.com"
    )


def test_screenshot_reference_is_relative_not_bytes(tmp_path: Path):
    root = tmp_path / "shots"
    target = root / "app.example.com" / "page.jpeg"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"\xff\xd8fake")
    ref = screenshot_reference(target, root)
    assert ref == "app.example.com/page.jpeg"
    assert b"\xff" not in ref.encode()


def test_build_screenshot_record_metadata(tmp_path: Path):
    img = tmp_path / "h" / "x.png"
    img.parent.mkdir()
    img.write_bytes(b"png")
    rec = build_screenshot_record(
        url="https://app.example.com",
        hostname="app.example.com",
        path=str(img),
        status="captured",
        screenshot_root=tmp_path,
    )
    assert rec["url"] == "https://app.example.com"
    assert rec["hostname"] == "app.example.com"
    assert rec["status"] == "captured"
    assert rec["path"] == "h/x.png"
    assert rec["content_type"] == "image/png"
    assert rec["captured_at"]


@pytest.mark.asyncio
async def test_gowitness_invocation_https(tmp_path: Path):
    plugin = GowitnessPlugin(_settings(tmp_path))
    with patch(
        "app.infrastructure.plugins.gowitness_plugin.which", return_value="/usr/bin/gowitness"
    ), patch(
        "app.infrastructure.plugins.gowitness_plugin.chrome_binary",
        return_value="/usr/bin/chromium",
    ), patch(
        "app.infrastructure.plugins.gowitness_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(0, "", ""),
    ) as run_cmd:
        result = await plugin.execute(_ctx())
    args = run_cmd.await_args.args[0]
    assert args[:4] == ["/usr/bin/gowitness", "scan", "single", "-u"]
    assert args[4] == "https://app.example.com"
    assert "-s" in args
    assert "-T" in args
    assert "--chrome-path" in args
    assert args[args.index("--chrome-path") + 1] == "/usr/bin/chromium"
    assert "--write-none" in args
    assert result.normalized["screenshots"][0]["status"] in {"captured", "failed"}


@pytest.mark.asyncio
async def test_gowitness_invocation_http(tmp_path: Path):
    plugin = GowitnessPlugin(_settings(tmp_path))
    ctx = _ctx(
        settings={
            "http_url": "http://app.example.com",
            "http": {"url": "http://app.example.com"},
            "screenshot_seen": set(),
        }
    )
    with patch(
        "app.infrastructure.plugins.gowitness_plugin.which", return_value="/usr/bin/gowitness"
    ), patch(
        "app.infrastructure.plugins.gowitness_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(0, "", ""),
    ) as run_cmd:
        await plugin.execute(ctx)
    assert run_cmd.await_args.args[0][4] == "http://app.example.com"


@pytest.mark.asyncio
async def test_gowitness_normalizes_metadata_from_saved_file(tmp_path: Path):
    plugin = GowitnessPlugin(_settings(tmp_path))

    async def fake_run(args, timeout=120.0):
        host_dir = tmp_path / "app.example.com"
        host_dir.mkdir(parents=True, exist_ok=True)
        (host_dir / "shot.jpeg").write_bytes(b"jpeg")
        return 0, "", ""

    with patch(
        "app.infrastructure.plugins.gowitness_plugin.which", return_value="/usr/bin/gowitness"
    ), patch(
        "app.infrastructure.plugins.gowitness_plugin.run_cmd",
        new_callable=AsyncMock,
        side_effect=fake_run,
    ):
        result = await plugin.execute(_ctx())
    shot = result.normalized["screenshots"][0]
    assert shot["status"] == "captured"
    assert shot["hostname"] == "app.example.com"
    assert shot["url"] == "https://app.example.com"
    assert shot["path"] == "app.example.com/shot.jpeg"
    assert shot["content_type"] == "image/jpeg"
    assert "captured_at" in shot


@pytest.mark.asyncio
async def test_gowitness_duplicate_url_skipped_without_second_run(tmp_path: Path):
    plugin = GowitnessPlugin(_settings(tmp_path))
    seen: set[str] = set()
    ctx = _ctx(settings={"http_url": "https://app.example.com/", "screenshot_seen": seen})
    with patch(
        "app.infrastructure.plugins.gowitness_plugin.which", return_value="/usr/bin/gowitness"
    ), patch(
        "app.infrastructure.plugins.gowitness_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(0, "", ""),
    ) as run_cmd:
        first = await plugin.execute(ctx)
        second = await plugin.execute(ctx)
    assert run_cmd.await_count == 1
    assert first.skipped is False
    assert second.skipped is True
    assert second.normalized["screenshots"][0]["status"] == "skipped"


@pytest.mark.asyncio
async def test_gowitness_timeout_isolated(tmp_path: Path):
    plugin = GowitnessPlugin(_settings(tmp_path))
    with patch(
        "app.infrastructure.plugins.gowitness_plugin.which", return_value="/usr/bin/gowitness"
    ), patch(
        "app.infrastructure.plugins.gowitness_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(124, "", "timeout"),
    ):
        result = await plugin.execute(_ctx())
    assert result.error == "timeout"
    assert result.normalized["screenshots"][0]["status"] == "timeout"
    assert result.normalized["screenshots"][0]["path"] is None


@pytest.mark.asyncio
async def test_gowitness_crash_does_not_raise(tmp_path: Path):
    plugin = GowitnessPlugin(_settings(tmp_path))
    with patch(
        "app.infrastructure.plugins.gowitness_plugin.which", return_value="/usr/bin/gowitness"
    ), patch(
        "app.infrastructure.plugins.gowitness_plugin.run_cmd",
        new_callable=AsyncMock,
        return_value=(2, "", "chrome exploded"),
    ):
        result = await plugin.execute(_ctx())
    assert result.skipped is False
    assert result.error
    assert result.normalized["screenshots"][0]["status"] == "failed"


@pytest.mark.asyncio
async def test_gowitness_skips_without_authorized_url(tmp_path: Path):
    plugin = GowitnessPlugin(_settings(tmp_path))
    with patch(
        "app.infrastructure.plugins.gowitness_plugin.run_cmd", new_callable=AsyncMock
    ) as run_cmd:
        result = await plugin.execute(_ctx(settings={}))
    run_cmd.assert_not_awaited()
    assert result.skipped is True


@pytest.mark.asyncio
async def test_gowitness_exception_isolated_by_orchestrator(tmp_path: Path):
    orch = InfrastructureOrchestrator(_settings(tmp_path))
    plugin = GowitnessPlugin(_settings(tmp_path))

    async def boom(_ctx):
        raise RuntimeError("gowitness exploded")

    plugin.execute = boom  # type: ignore[method-assign]
    meta: dict = {}
    out = await orch._run_plugin(plugin, _ctx(), meta)
    assert out == {}
    assert "gowitness exploded" in (meta["gowitness"].get("error") or "")


@pytest.mark.asyncio
async def test_gowitness_failure_does_not_stop_scan(tmp_path: Path):
    orch = InfrastructureOrchestrator(_settings(tmp_path))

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
                    "technologies": ["nginx"],
                }
            }
        if name == "gowitness":
            plugin_meta[name] = {"error": "timeout"}
            return {}
        plugin_meta[name] = {}
        return {}

    with patch.object(InfrastructureOrchestrator, "_run_plugin", fake_run_plugin):
        asset = await orch._scan_asset(
            {
                "asset_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "fqdn": "app.example.com",
                "ip": ["93.184.216.34"],
            }
        )
    assert asset.hostname == "app.example.com"
    assert asset.http and asset.http.url == "https://app.example.com"
    assert asset.skipped is False
