"""Subfinder + dnsx: binary invocation, parsing, timeout, isolation, fallback, dedupe."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.application.services.orchestrator import DiscoveryOrchestrator
from app.core.config import Settings
from app.domain.entities.discovery import DiscoveryTarget, TargetKind
from app.domain.schemas.discovery import DiscoveredAsset
from app.infrastructure.plugins.base import DiscoveryPlugin, DiscoveryResult, RawFinding
from app.infrastructure.plugins.binary_plugins import DnsBrutePlugin, SubfinderPlugin
from app.infrastructure.plugins.helpers import (
    binary_available,
    parse_dnsx_json_line,
    parse_dnsx_text_line,
    run_command,
)
from app.infrastructure.validation.dns_validator import DnsValidator


def _settings(**overrides) -> Settings:
    settings = Settings()
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def _target(domain: str = "example.com") -> DiscoveryTarget:
    return DiscoveryTarget(value=domain, kind=TargetKind.DOMAIN)


class _StubPlugin(DiscoveryPlugin):
    def __init__(
        self,
        name: str,
        findings: list[RawFinding] | None = None,
        error: str | None = None,
        boom: bool = False,
    ) -> None:
        self.name = name
        self.version = "test"
        self._findings = findings or []
        self._error = error
        self._boom = boom

    async def validate(self) -> bool:
        return True

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        if self._boom:
            raise RuntimeError(f"{self.name} crashed")
        result = DiscoveryResult(plugin=self.name, error=self._error)
        result.findings = list(self._findings)
        result.mark_done()
        return result


async def _identity_validate(assets: list[DiscoveredAsset]) -> list[DiscoveredAsset]:
    return assets


def _orch(plugins: list[DiscoveryPlugin]) -> DiscoveryOrchestrator:
    orch = DiscoveryOrchestrator(_settings(), MagicMock())
    orch._plugins = plugins
    orch._validator.validate_many = _identity_validate  # type: ignore[method-assign]
    orch._validator.last_method = "dnspython"
    return orch


def test_binary_available_uses_which():
    with patch(
        "app.infrastructure.plugins.helpers.shutil.which",
        return_value="/usr/local/bin/subfinder",
    ):
        assert binary_available("subfinder") is True
    with patch("app.infrastructure.plugins.helpers.shutil.which", return_value=None):
        assert binary_available("dnsx") is False


@pytest.mark.asyncio
async def test_subfinder_validate_requires_binary_on_path():
    plugin = SubfinderPlugin(_settings())
    with patch(
        "app.infrastructure.plugins.binary_plugins.binary_available", return_value=False
    ):
        assert await plugin.validate() is False
    with patch(
        "app.infrastructure.plugins.binary_plugins.binary_available", return_value=True
    ):
        assert await plugin.validate() is True


@pytest.mark.asyncio
async def test_subfinder_skipped_when_binary_disabled():
    plugin = SubfinderPlugin(_settings(binary_plugin_enabled=False))
    with patch(
        "app.infrastructure.plugins.binary_plugins.binary_available", return_value=True
    ):
        assert await plugin.validate() is False
        result = await plugin.discover(_target())
    assert result.skipped is True
    assert result.findings == []


@pytest.mark.asyncio
async def test_subfinder_invokes_pinned_args():
    plugin = SubfinderPlugin(_settings(plugin_timeout_seconds=42.0))
    captured: dict = {}

    async def fake_run(args, **kwargs):
        captured["args"] = list(args)
        captured["kwargs"] = kwargs
        return 0, "www.example.com\napi.example.com\n", ""

    with (
        patch(
            "app.infrastructure.plugins.binary_plugins.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.binary_plugins.run_command",
            side_effect=fake_run,
        ),
    ):
        result = await plugin.discover(_target())

    assert captured["args"][0] == "subfinder"
    assert captured["args"] == [
        "subfinder",
        "-d",
        "example.com",
        "-silent",
        "-all",
        "-disable-update-check",
    ]
    assert captured["kwargs"]["timeout"] == 42.0
    assert [f.hostname for f in result.findings] == ["api.example.com", "www.example.com"]
    assert result.error is None
    assert all(f.source == "subfinder" for f in result.findings)


@pytest.mark.asyncio
async def test_subfinder_parses_lines_and_drops_out_of_scope():
    plugin = SubfinderPlugin(_settings())
    stdout = "\n".join(
        [
            "WWW.Example.COM",
            "evil.other.com",
            "not a host",
            "https://api.example.com/path",
            "example.com",
        ]
    )
    with (
        patch(
            "app.infrastructure.plugins.binary_plugins.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.binary_plugins.run_command",
            new=AsyncMock(return_value=(0, stdout, "")),
        ),
    ):
        result = await plugin.discover(_target())

    hosts = {f.hostname for f in result.findings}
    assert hosts == {"www.example.com", "api.example.com", "example.com"}
    assert "evil.other.com" not in hosts


@pytest.mark.asyncio
async def test_subfinder_timeout_sets_error_without_raising():
    plugin = SubfinderPlugin(_settings())
    with (
        patch(
            "app.infrastructure.plugins.binary_plugins.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.binary_plugins.run_command",
            new=AsyncMock(return_value=(124, "", "timeout")),
        ),
    ):
        result = await plugin.discover(_target())

    assert result.error == "timeout"
    assert result.findings == []
    assert result.skipped is False


@pytest.mark.asyncio
async def test_run_command_timeout_returns_124():
    code, out, err = await run_command(["sleep", "5"], timeout=0.2)
    assert code == 124
    assert out == ""
    assert err == "timeout"


def test_parse_dnsx_text_and_json():
    text = parse_dnsx_text_line("www.example.com [A] [93.184.216.34] [2606:2800::1]")
    assert text is not None
    host, ips = text
    assert host == "www.example.com"
    assert ips == ["93.184.216.34", "2606:2800::1"]

    parsed = parse_dnsx_json_line(
        '{"host":"www.example.com","ttl":300,"a":["93.184.216.34","93.184.216.34"],'
        '"aaaa":["2606:2800::1"],"cname":["example.com"],"ns":["a.iana-servers.net"],'
        '"mx":["0 ."],"txt":["v=spf1 -all"]}'
    )
    assert parsed is not None
    assert parsed.host == "www.example.com"
    assert parsed.ips == ["2606:2800::1", "93.184.216.34"]
    assert parsed.records["A"] == ["93.184.216.34"]
    assert parsed.records["CNAME"] == ["example.com"]
    assert parsed.ttl == 300
    assert parse_dnsx_json_line("not-json") is None
    assert parse_dnsx_json_line("{") is None


@pytest.mark.asyncio
async def test_dnsx_validation_invokes_json_flags_and_enriches():
    assets = [
        DiscoveredAsset(
            hostname="www",
            root_domain="example.com",
            fqdn="www.example.com",
            discovery_source=["subfinder"],
            discovery_time=datetime.now(timezone.utc),
        ),
        DiscoveredAsset(
            hostname="api",
            root_domain="example.com",
            fqdn="api.example.com",
            discovery_source=["crt_sh"],
            discovery_time=datetime.now(timezone.utc),
        ),
    ]
    jsonl = (
        '{"host":"www.example.com","ttl":60,"a":["93.184.216.34"]}\n'
        '{"host":"api.example.com","a":["93.184.216.34","203.0.113.10"]}\n'
    )
    captured: dict = {}

    async def fake_run(args, **kwargs):
        captured["args"] = list(args)
        captured["input"] = kwargs.get("input_text")
        captured["timeout"] = kwargs.get("timeout")
        return 0, jsonl, ""

    validator = DnsValidator(timeout=33.0)
    with (
        patch(
            "app.infrastructure.validation.dns_validator.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.validation.dns_validator.run_command",
            side_effect=fake_run,
        ),
    ):
        await validator.validate_many(assets)

    assert captured["args"][0] == "dnsx"
    assert "-json" in captured["args"]
    assert "-silent" in captured["args"]
    assert "-a" in captured["args"]
    assert "-aaaa" in captured["args"]
    assert "-disable-update-check" in captured["args"]
    assert captured["timeout"] == 33.0
    assert "www.example.com" in captured["input"]
    assert validator.last_method == "dnsx"
    by_fqdn = {a.fqdn: a for a in assets}
    assert by_fqdn["www.example.com"].status == "resolved"
    assert by_fqdn["www.example.com"].resolved_ips == ["93.184.216.34"]
    assert by_fqdn["api.example.com"].resolved_ips == ["203.0.113.10", "93.184.216.34"]
    assert by_fqdn["www.example.com"].records["A"] == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_dnsx_timeout_falls_back_to_dnspython():
    asset = DiscoveredAsset(
        hostname="www",
        root_domain="example.com",
        fqdn="www.example.com",
        discovery_source=["subfinder"],
    )
    validator = DnsValidator(timeout=5.0)

    async def fake_one(a: DiscoveredAsset) -> DiscoveredAsset:
        a.status = "resolved"
        a.resolved_ips = ["93.184.216.34"]
        a.records = {"A": ["93.184.216.34"]}
        return a

    with (
        patch(
            "app.infrastructure.validation.dns_validator.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.validation.dns_validator.run_command",
            new=AsyncMock(return_value=(124, "", "timeout")),
        ),
        patch.object(validator, "validate_one", side_effect=fake_one),
    ):
        await validator.validate_many([asset])

    assert validator.last_method == "dnspython"
    assert asset.resolved_ips == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_dnsx_unavailable_uses_dnspython():
    asset = DiscoveredAsset(
        hostname="www",
        root_domain="example.com",
        fqdn="www.example.com",
        discovery_source=["crt_sh"],
    )
    validator = DnsValidator()

    async def fake_one(a: DiscoveredAsset) -> DiscoveredAsset:
        a.status = "unresolved"
        return a

    with (
        patch(
            "app.infrastructure.validation.dns_validator.binary_available",
            return_value=False,
        ),
        patch.object(validator, "validate_one", side_effect=fake_one) as mocked,
    ):
        await validator.validate_many([asset])

    mocked.assert_awaited()
    assert validator.last_method == "dnspython"


@pytest.mark.asyncio
async def test_dnsx_partial_coverage_falls_back_for_missing_hosts():
    covered = DiscoveredAsset(
        hostname="www", root_domain="example.com", fqdn="www.example.com"
    )
    missing = DiscoveredAsset(
        hostname="api", root_domain="example.com", fqdn="api.example.com"
    )
    validator = DnsValidator()

    async def fake_one(a: DiscoveredAsset) -> DiscoveredAsset:
        a.status = "resolved"
        a.resolved_ips = ["203.0.113.10"]
        return a

    with (
        patch(
            "app.infrastructure.validation.dns_validator.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.validation.dns_validator.run_command",
            new=AsyncMock(
                return_value=(0, '{"host":"www.example.com","a":["1.2.3.4"]}\n', "")
            ),
        ),
        patch.object(validator, "validate_one", side_effect=fake_one),
    ):
        await validator.validate_many([covered, missing])

    assert validator.last_method == "dnsx+dnspython"
    assert covered.resolved_ips == ["1.2.3.4"]
    assert missing.resolved_ips == ["203.0.113.10"]


@pytest.mark.asyncio
async def test_dns_brute_falls_back_to_dnspython_when_dnsx_fails(tmp_path):
    wordlist = tmp_path / "subs.txt"
    wordlist.write_text("www\napi\n")
    plugin = DnsBrutePlugin(
        _settings(dns_brute_enabled=True, dns_brute_wordlist=str(wordlist))
    )

    class FakeResolver:
        lifetime = 2.0

        async def resolve(self, host: str, rtype: str):
            if host == "www.example.com":
                return object()
            raise Exception("nxdomain")

    with (
        patch(
            "app.infrastructure.plugins.binary_plugins.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.binary_plugins.run_command",
            new=AsyncMock(return_value=(124, "", "timeout")),
        ),
        patch("dns.asyncresolver.Resolver", return_value=FakeResolver()),
    ):
        result = await plugin.discover(_target())

    assert result.metadata["method"] == "dnspython"
    assert [f.hostname for f in result.findings] == ["www.example.com"]
    assert result.error is None


@pytest.mark.asyncio
async def test_dns_brute_parses_dnsx_text_and_dedupes_ips(tmp_path):
    wordlist = tmp_path / "subs.txt"
    wordlist.write_text("www\n")
    plugin = DnsBrutePlugin(
        _settings(dns_brute_enabled=True, dns_brute_wordlist=str(wordlist))
    )
    stdout = (
        "www.example.com [A] [93.184.216.34]\n"
        "www.example.com [A] [93.184.216.34]\n"
        "www.example.com [AAAA] [2606:2800::1]\n"
    )
    with (
        patch(
            "app.infrastructure.plugins.binary_plugins.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.binary_plugins.run_command",
            new=AsyncMock(return_value=(0, stdout, "")),
        ),
    ):
        result = await plugin.discover(_target())

    assert result.metadata["method"] == "dnsx"
    assert len(result.findings) == 1
    assert result.findings[0].hostname == "www.example.com"
    assert result.findings[0].extra["ips"] == ["93.184.216.34", "2606:2800::1"]


@pytest.mark.asyncio
async def test_subfinder_failure_does_not_stop_other_sources():
    orch = _orch(
        [
            _StubPlugin("subfinder", boom=True),
            _StubPlugin(
                "crt_sh",
                findings=[
                    RawFinding(hostname="www.example.com", source="crt_sh"),
                    RawFinding(hostname="api.example.com", source="crt_sh"),
                ],
            ),
        ]
    )
    obj = await orch.discover(_target())
    assert "subfinder" in obj.scan_metadata.plugins_failed
    assert "crt_sh" in obj.scan_metadata.plugins_run
    assert {a.fqdn for a in obj.subdomains} == {
        "www.example.com",
        "api.example.com",
    }
    assert obj.scan_metadata.scan_status == "partial"


@pytest.mark.asyncio
async def test_subfinder_timeout_error_still_merges_other_plugins():
    plugin = SubfinderPlugin(_settings())
    orch = _orch(
        [
            plugin,
            _StubPlugin(
                "rapiddns",
                findings=[RawFinding(hostname="mail.example.com", source="rapiddns")],
            ),
        ]
    )
    with (
        patch(
            "app.infrastructure.plugins.binary_plugins.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.binary_plugins.run_command",
            new=AsyncMock(return_value=(124, "", "timeout")),
        ),
    ):
        obj = await orch.discover(_target())

    assert "subfinder" in obj.scan_metadata.plugins_failed
    assert [a.fqdn for a in obj.subdomains] == ["mail.example.com"]


@pytest.mark.asyncio
async def test_orchestrator_dedupes_hosts_and_ips_across_sources():
    orch = _orch(
        [
            _StubPlugin(
                "subfinder",
                findings=[
                    RawFinding(
                        hostname="api.example.com",
                        source="subfinder",
                        extra={"ips": ["203.0.113.10", "203.0.113.11"]},
                    ),
                    RawFinding(
                        hostname="www.example.com",
                        source="subfinder",
                        extra={"ips": ["203.0.113.10"]},
                    ),
                ],
            ),
            _StubPlugin(
                "crt_sh",
                findings=[
                    RawFinding(
                        hostname="api.example.com",
                        source="crt_sh",
                        extra={"ips": ["203.0.113.11", "203.0.113.12"]},
                    ),
                    RawFinding(hostname="API.example.com", source="crt_sh"),
                ],
            ),
        ]
    )
    obj = await orch.discover(_target())
    by_fqdn = {a.fqdn: a for a in obj.subdomains}
    assert set(by_fqdn) == {"api.example.com", "www.example.com"}
    assert by_fqdn["api.example.com"].discovery_source == ["subfinder", "crt_sh"]
    assert by_fqdn["api.example.com"].resolved_ips == [
        "203.0.113.10",
        "203.0.113.11",
        "203.0.113.12",
    ]
    ip_index = {row.ip: row.hostnames for row in obj.resolved_ips}
    assert ip_index["203.0.113.10"] == ["api.example.com", "www.example.com"]
    assert len(obj.resolved_ips) == 3
