"""DNS intelligence adapter (A/AAAA/MX/TXT/… + DNSSEC hints). No scanning."""

from __future__ import annotations

import asyncio
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver

from app.domain.entities.profile import TargetInput, TargetKind
from app.infrastructure.adapters.base import IntelligenceAdapter
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

RECORD_TYPES = (
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
    "CAA",
    "SOA",
    "NS",
    "SRV",
    "PTR",
)


class DnsIntelligenceAdapter(IntelligenceAdapter):
    name = "dns"

    def __init__(self) -> None:
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = 5.0

    async def gather(self, target: TargetInput) -> dict[str, Any]:
        host = self._resolve_query_name(target)
        if not host:
            return {"dns": [], "metadata": {"dns": {"skipped": True}}}

        records: list[dict[str, Any]] = []
        dnssec = {"enabled": None, "detail": None}

        async def _lookup(rtype: str) -> None:
            try:
                answer = await self._resolver.resolve(host, rtype)
                ttl = int(answer.rrset.ttl) if answer.rrset is not None else None
                for rr in answer:
                    records.append(
                        {
                            "name": host,
                            "type": rtype,
                            "value": rr.to_text(),
                            "ttl": ttl,
                        }
                    )
            except (
                dns.resolver.NXDOMAIN,
                dns.resolver.NoAnswer,
                dns.resolver.NoNameservers,
                dns.exception.Timeout,
                dns.exception.DNSException,
            ):
                return
            except Exception as exc:  # pragma: no cover - defensive
                logger.info("dns_lookup_error", type=rtype, error=str(exc))

        await asyncio.gather(*[_lookup(t) for t in RECORD_TYPES])

        try:
            await self._resolver.resolve(host, "DNSKEY")
            dnssec = {"enabled": True, "detail": "DNSKEY present"}
        except Exception:
            dnssec = {"enabled": False, "detail": "DNSKEY not found or not resolvable"}

        return {
            "dns": records,
            "metadata": {"dns": {"query": host, "dnssec": dnssec, "count": len(records)}},
        }

    def _resolve_query_name(self, target: TargetInput) -> str | None:
        if target.kind == TargetKind.DOMAIN:
            return target.value.strip(".").lower()
        if target.kind == TargetKind.IP:
            # reverse DNS (PTR)
            return target.value
        return None
