"""DNS validation for discovered assets (dnspython; dig/dnsx optional)."""

from __future__ import annotations

import asyncio
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.domain.schemas.discovery import DiscoveredAsset
from app.infrastructure.plugins.helpers import binary_available, run_command

RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "MX", "TXT")


class DnsValidator:
    def __init__(self, concurrency: int = 40) -> None:
        self._sem = asyncio.Semaphore(concurrency)
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = 3.0

    async def validate_many(self, assets: list[DiscoveredAsset]) -> list[DiscoveredAsset]:
        await asyncio.gather(*[self.validate_one(a) for a in assets])
        return assets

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

            asset.records = records
            asset.resolved_ips = sorted(set(ips))
            asset.ttl = ttl
            asset.dnssec = dnssec
            if ips or records.get("CNAME") or records.get("NS") or records.get("MX"):
                asset.status = "resolved"
            else:
                asset.status = "unresolved"
            return asset

    @staticmethod
    async def dig_available() -> bool:
        return binary_available("dig")

    @staticmethod
    async def dnsx_available() -> bool:
        return binary_available("dnsx")
