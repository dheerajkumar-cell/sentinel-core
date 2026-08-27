"""DNS validation for discovered assets (dnsx when available; dnspython fallback)."""

from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.domain.schemas.discovery import DiscoveredAsset
from app.infrastructure.plugins.helpers import (
    binary_available,
    parse_dnsx_json_line,
    run_command,
    unique_sorted,
)

RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "MX", "TXT")
_DNSX_ARGS = [
    "dnsx",
    "-silent",
    "-json",
    "-a",
    "-aaaa",
    "-cname",
    "-ns",
    "-mx",
    "-txt",
    "-disable-update-check",
]


def _merge_records(
    existing: dict[str, list[str]], incoming: dict[str, list[str]]
) -> dict[str, list[str]]:
    merged = dict(existing)
    for rtype, values in incoming.items():
        merged[rtype] = unique_sorted([*merged.get(rtype, []), *values])
    return merged


def _mark_resolution(asset: DiscoveredAsset) -> None:
    if (
        asset.resolved_ips
        or asset.records.get("CNAME")
        or asset.records.get("NS")
        or asset.records.get("MX")
    ):
        asset.status = "resolved"
    else:
        asset.status = "unresolved"


class DnsValidator:
    def __init__(self, concurrency: int = 40, timeout: float = 90.0) -> None:
        self._sem = asyncio.Semaphore(concurrency)
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = 3.0
        self._timeout = timeout
        self.last_method = "dnspython"

    async def validate_many(self, assets: list[DiscoveredAsset]) -> list[DiscoveredAsset]:
        if not assets:
            return assets
        dnsx_ok = False
        if binary_available("dnsx"):
            try:
                dnsx_ok = await self._validate_with_dnsx(assets)
            except Exception:
                dnsx_ok = False
        remaining = [a for a in assets if a.status == "discovered"]
        if remaining:
            await asyncio.gather(*[self.validate_one(a) for a in remaining])
        if dnsx_ok and remaining:
            self.last_method = "dnsx+dnspython"
        elif dnsx_ok:
            self.last_method = "dnsx"
        else:
            self.last_method = "dnspython"
        return assets

    async def _validate_with_dnsx(self, assets: list[DiscoveredAsset]) -> bool:
        """Apply dnsx JSONL results. False means caller should use dnspython for all."""
        by_fqdn = {asset.fqdn: asset for asset in assets}
        code, out, _err = await run_command(
            list(_DNSX_ARGS),
            timeout=self._timeout,
            input_text="\n".join(by_fqdn.keys()),
        )
        if code != 0:
            return False
        for line in out.splitlines():
            parsed = parse_dnsx_json_line(line)
            if parsed is None:
                continue
            asset = by_fqdn.get(parsed.host)
            if asset is None:
                continue
            asset.resolved_ips = unique_sorted([*asset.resolved_ips, *parsed.ips])
            asset.records = _merge_records(asset.records, parsed.records)
            if parsed.ttl is not None and asset.ttl is None:
                asset.ttl = parsed.ttl
            if parsed.dnssec is True:
                asset.dnssec = True
            elif asset.dnssec is None:
                asset.dnssec = False
            _mark_resolution(asset)
        return True

    async def validate_one(self, asset: DiscoveredAsset) -> DiscoveredAsset:
        async with self._sem:
            records: dict[str, list[str]] = {}
            ips: list[str] = []
            ttl: int | None = None
            for rtype in RECORD_TYPES:
                try:
                    ans = await self._resolver.resolve(asset.fqdn, rtype)
                    values = [rr.to_text() for rr in ans]
                    records[rtype] = values
                    if rtype in {"A", "AAAA"}:
                        ips.extend(values)
                    if ttl is None and ans.rrset is not None:
                        ttl = int(ans.rrset.ttl)
                except (
                    dns.resolver.NXDOMAIN,
                    dns.resolver.NoAnswer,
                    dns.resolver.NoNameservers,
                    dns.exception.Timeout,
                    dns.exception.DNSException,
                ):
                    continue
            dnssec = None
            try:
                await self._resolver.resolve(asset.fqdn, "DNSKEY")
                dnssec = True
            except Exception:
                dnssec = False

            asset.records = _merge_records(asset.records, records)
            asset.resolved_ips = unique_sorted([*asset.resolved_ips, *ips])
            if ttl is not None and asset.ttl is None:
                asset.ttl = ttl
            if dnssec is True:
                asset.dnssec = True
            elif asset.dnssec is None:
                asset.dnssec = dnssec
            _mark_resolution(asset)
            return asset

    @staticmethod
    async def dig_available() -> bool:
        return binary_available("dig")

    @staticmethod
    async def dnsx_available() -> bool:
        return binary_available("dnsx")
