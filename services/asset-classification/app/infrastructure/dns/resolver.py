"""Optional DNS record enrichment before classification."""

from __future__ import annotations

from typing import Any

import dns.asyncresolver
import dns.exception
import dns.rdatatype

from app.core.config import Settings
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA")


class DnsEnricher:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._resolver = dns.asyncresolver.Resolver(configure=True)
        self._resolver.lifetime = settings.dns_timeout_seconds

    async def lookup(self, fqdn: str) -> dict[str, list[str]]:
        if not self._settings.dns_lookup_enabled:
            return {}
        out: dict[str, list[str]] = {}
        for rr in _TYPES:
            try:
                rdtype = getattr(dns.rdatatype, rr)
                answer = await self._resolver.resolve(fqdn, rdtype)
                values = [rdata.to_text().rstrip(".") for rdata in answer]
                if values:
                    out[rr] = values
            except dns.exception.DNSException:
                continue
            except Exception as exc:  # noqa: BLE001
                logger.debug("dns_lookup_failed", fqdn=fqdn, rr=rr, error=str(exc))
        return out

    async def enrich_subdomains(
        self, discovery: dict[str, Any], *, max_lookups: int = 200
    ) -> dict[str, Any]:
        """Fill missing records/IPs via passive DNS lookups (best-effort)."""
        subs = list(discovery.get("subdomains") or [])
        enriched = []
        lookups = 0
        for sub in subs:
            if not isinstance(sub, dict):
                enriched.append(sub)
                continue
            item = dict(sub)
            records = dict(item.get("records") or {})
            ips = list(item.get("resolved_ips") or [])
            fqdn = str(item.get("fqdn") or item.get("hostname") or "")
            needs = not records or not ips
            if needs and fqdn and lookups < max_lookups:
                looked = await self.lookup(fqdn)
                lookups += 1
                if looked:
                    merged = {**{k.upper(): v for k, v in records.items()}, **looked}
                    item["records"] = merged
                    if not ips:
                        ips = list(merged.get("A", [])) + list(merged.get("AAAA", []))
                        item["resolved_ips"] = ips
                    if ips and item.get("status") in {None, "discovered", "unresolved"}:
                        item["status"] = "resolved"
            enriched.append(item)
        discovery = dict(discovery)
        discovery["subdomains"] = enriched
        return discovery
