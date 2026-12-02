"""Optional DNS record enrichment before classification.

Enrichment is best-effort and strictly time-boxed. Lookups run concurrently
(bounded by ``AC_DNS_CONCURRENCY`` in-flight queries) and the whole pass is
cut off after ``AC_DNS_MAX_SECONDS``; hosts that were not reached in time are
classified from whatever discovery already knew about them. A serial pass
(7 record types x up to 200 hosts x a 3s ceiling each) could run for over an
hour, far longer than any caller waits for a classification job.
"""

from __future__ import annotations

import asyncio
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
        self._query_sem = asyncio.Semaphore(max(1, settings.dns_concurrency))

    async def _query(self, fqdn: str, rr: str) -> tuple[str, list[str]]:
        async with self._query_sem:
            try:
                rdtype = getattr(dns.rdatatype, rr)
                answer = await self._resolver.resolve(fqdn, rdtype)
                return rr, [rdata.to_text().rstrip(".") for rdata in answer]
            except dns.exception.DNSException:
                return rr, []
            except Exception as exc:  # noqa: BLE001
                logger.debug("dns_lookup_failed", fqdn=fqdn, rr=rr, error=str(exc))
                return rr, []

    async def lookup(self, fqdn: str) -> dict[str, list[str]]:
        """Resolve every record type for one host, concurrently."""
        if not self._settings.dns_lookup_enabled:
            return {}
        results = await asyncio.gather(*(self._query(fqdn, rr) for rr in _TYPES))
        return {rr: values for rr, values in results if values}

    @staticmethod
    def _apply(item: dict[str, Any], looked: dict[str, list[str]]) -> dict[str, Any]:
        if not looked:
            return item
        records = dict(item.get("records") or {})
        ips = list(item.get("resolved_ips") or [])
        merged = {**{k.upper(): v for k, v in records.items()}, **looked}
        item["records"] = merged
        if not ips:
            ips = list(merged.get("A", [])) + list(merged.get("AAAA", []))
            item["resolved_ips"] = ips
        if ips and item.get("status") in {None, "discovered", "unresolved"}:
            item["status"] = "resolved"
        return item

    async def enrich_subdomains(
        self, discovery: dict[str, Any], *, max_lookups: int = 200
    ) -> dict[str, Any]:
        """Fill missing records/IPs via passive DNS lookups (best-effort)."""
        subs = list(discovery.get("subdomains") or [])
        enriched: list[Any] = []
        pending: dict[int, asyncio.Task[dict[str, list[str]]]] = {}

        for index, sub in enumerate(subs):
            if not isinstance(sub, dict):
                enriched.append(sub)
                continue
            item = dict(sub)
            enriched.append(item)
            fqdn = str(item.get("fqdn") or item.get("hostname") or "")
            needs = not item.get("records") or not item.get("resolved_ips")
            if (
                needs
                and fqdn
                and len(pending) < max_lookups
                and self._settings.dns_lookup_enabled
            ):
                pending[index] = asyncio.create_task(self.lookup(fqdn))

        timed_out = 0
        if pending:
            budget = max(1.0, float(self._settings.dns_max_seconds))
            done, not_done = await asyncio.wait(pending.values(), timeout=budget)
            for task in not_done:
                task.cancel()
            if not_done:
                await asyncio.gather(*not_done, return_exceptions=True)
            timed_out = len(not_done)
            for index, task in pending.items():
                if task in done and not task.cancelled() and task.exception() is None:
                    enriched[index] = self._apply(enriched[index], task.result())
            logger.info(
                "dns_enrichment_complete",
                lookups=len(pending),
                completed=len(done),
                cut_off_by_budget=timed_out,
                budget_seconds=budget,
            )

        discovery = dict(discovery)
        discovery["subdomains"] = enriched
        return discovery
