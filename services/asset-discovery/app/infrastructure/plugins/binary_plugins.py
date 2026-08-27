"""Binary-backed discovery plugins (Subfinder, Amass, Assetfinder, Findomain, dnsx/massdns)."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.domain.entities.discovery import DiscoveryTarget, TargetKind
from app.infrastructure.plugins.base import DiscoveryPlugin, DiscoveryResult, RawFinding
from app.infrastructure.plugins.helpers import (
    binary_available,
    clean_hostname,
    parse_dnsx_text_line,
    run_command,
)


class _BinarySubdomainPlugin(DiscoveryPlugin):
    binary: str = ""
    args_template: list[str] = []

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def validate(self) -> bool:
        return self._settings.binary_plugin_enabled and binary_available(self.binary)

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        if not await self.validate():
            result.skipped = True
            result.skipped_reason = f"binary_unavailable:{self.binary}"
            result.mark_done()
            return result

        args = [self.binary, *[a.format(domain=target.value) for a in self.args_template]]
        code, out, err = await run_command(
            args, timeout=self._settings.plugin_timeout_seconds
        )
        if code not in (0,):
            result.error = (err or out or f"exit_{code}")[:500]
            result.mark_done()
            return result

        hosts: set[str] = set()
        for line in out.splitlines():
            host = clean_hostname(line.strip())
            if host and (host == target.value or host.endswith("." + target.value)):
                hosts.add(host)
        result.findings = [
            RawFinding(hostname=h, source=self.name) for h in sorted(hosts)
        ]
        result.mark_done()
        return result


class SubfinderPlugin(_BinarySubdomainPlugin):
    name = "subfinder"
    version = "1.0.0"
    binary = "subfinder"
    requires_binary = "subfinder"
    args_template = ["-d", "{domain}", "-silent", "-all", "-disable-update-check"]


class AmassPlugin(_BinarySubdomainPlugin):
    name = "amass"
    version = "1.0.0"
    binary = "amass"
    requires_binary = "amass"
    args_template = ["enum", "-passive", "-d", "{domain}", "-nocolor"]


class AssetfinderPlugin(_BinarySubdomainPlugin):
    name = "assetfinder"
    version = "1.0.0"
    binary = "assetfinder"
    requires_binary = "assetfinder"
    args_template = ["--subs-only", "{domain}"]


class FindomainPlugin(_BinarySubdomainPlugin):
    name = "findomain"
    version = "1.0.0"
    binary = "findomain"
    requires_binary = "findomain"
    args_template = ["-t", "{domain}", "-q"]


class DnsBrutePlugin(DiscoveryPlugin):
    """Wordlist DNS discovery via dnsx when available, else dnspython."""

    name = "dns_brute"
    version = "1.0.0"

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        from pathlib import Path

        import dns.asyncresolver

        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN or not self._settings.dns_brute_enabled:
            result.skipped = True
            result.skipped_reason = "disabled_or_not_domain"
            result.mark_done()
            return result

        path = Path(self._settings.dns_brute_wordlist)
        if not path.is_file():
            result.skipped = True
            result.skipped_reason = "wordlist_missing"
            result.mark_done()
            return result

        words = [
            w.strip().lower()
            for w in path.read_text().splitlines()
            if w.strip() and not w.startswith("#")
        ][:500]
        domain = target.value.strip(".").lower()
        candidates = [f"{w}.{domain}" for w in words]

        if binary_available("dnsx"):
            code, out, err = await run_command(
                ["dnsx", "-silent", "-a", "-resp", "-disable-update-check"],
                timeout=self._settings.plugin_timeout_seconds,
                input_text="\n".join(candidates),
            )
            if code == 0:
                hosts: dict[str, list[str]] = {}
                for line in out.splitlines():
                    parsed = parse_dnsx_text_line(line)
                    if not parsed:
                        continue
                    host, ips = parsed
                    hosts.setdefault(host, [])
                    for ip in ips:
                        if ip not in hosts[host]:
                            hosts[host].append(ip)
                result.findings = [
                    RawFinding(
                        hostname=h,
                        source=self.name,
                        evidence="dnsx",
                        extra={"ips": ips} if ips else {},
                    )
                    for h, ips in sorted(hosts.items())
                ]
                result.metadata["method"] = "dnsx"
                result.mark_done()
                return result

        # Fallback: concurrent A lookups
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 2.0
        found: list[RawFinding] = []

        async def _probe(host: str) -> None:
            try:
                await resolver.resolve(host, "A")
                found.append(RawFinding(hostname=host, source=self.name, evidence="dnspython"))
            except Exception:
                return

        import asyncio

        sem = asyncio.Semaphore(50)

        async def _wrapped(h: str) -> None:
            async with sem:
                await _probe(h)

        await asyncio.gather(*[_wrapped(h) for h in candidates])
        result.findings = found
        result.metadata["method"] = "dnspython"
        result.mark_done()
        return result
