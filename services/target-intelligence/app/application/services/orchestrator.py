"""Intelligence gathering orchestrator — runs replaceable adapters concurrently."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from app.application.services.confidence import score_profile
from app.application.services.enrichment.assembler import assemble_asset_intelligence
from app.core.config import Settings
from app.domain.entities.profile import IntelligenceProfile, TargetInput, TargetKind
from app.infrastructure.adapters.asn_adapter import AsnIntelligenceAdapter
from app.infrastructure.adapters.certificate_adapter import CertificateIntelligenceAdapter
from app.infrastructure.adapters.cloud_adapter import CloudIntelligenceAdapter
from app.infrastructure.adapters.dns_adapter import DnsIntelligenceAdapter
from app.infrastructure.adapters.organization_adapter import OrganizationIntelligenceAdapter
from app.infrastructure.adapters.passive_osint_adapter import PassiveOsintAdapter
from app.infrastructure.adapters.whois_adapter import WhoisIntelligenceAdapter
from app.infrastructure.http.client import HttpClient
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class IntelligenceOrchestrator:
    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http
        self._dns = DnsIntelligenceAdapter()
        self._whois = WhoisIntelligenceAdapter(settings, http)
        self._asn = AsnIntelligenceAdapter(settings, http)
        self._certs = CertificateIntelligenceAdapter(settings, http)
        self._cloud = CloudIntelligenceAdapter()
        self._org = OrganizationIntelligenceAdapter()
        self._osint = PassiveOsintAdapter(settings, http)

    async def gather(
        self, target: TargetInput, *, job_id: Optional[UUID] = None
    ) -> IntelligenceProfile:
        started = datetime.now(timezone.utc)
        sem = asyncio.Semaphore(self._settings.gather_worker_concurrency)
        timings: dict[str, float] = {}

        async def _run(adapter_name: str, coro):
            async with sem:
                t0 = time.perf_counter()
                try:
                    result = await coro
                    timings[adapter_name] = (time.perf_counter() - t0) * 1000
                    return adapter_name, result
                except Exception as exc:
                    timings[adapter_name] = (time.perf_counter() - t0) * 1000
                    logger.warning("adapter_failed", adapter=adapter_name, error=str(exc))
                    return adapter_name, {"metadata": {adapter_name: {"error": str(exc)}}}

        results = await asyncio.gather(
            _run("dns", self._dns.gather(target)),
            _run("whois", self._whois.gather(target)),
            _run("asn", self._asn.gather(target)),
            _run("certificates", self._certs.gather(target)),
            _run("organization", self._org.gather(target)),
            _run("passive_osint", self._osint.gather(target)),
        )
        merged: dict[str, Any] = {
            "target": {
                "value": target.value,
                "kind": target.kind.value,
                "organization_name": target.organization_name,
            },
            "organization": {},
            "whois": {},
            "asn": [],
            "dns": [],
            "certificates": [],
            "cloud": [],
            "related_domains": [],
            "metadata": {"adapters": {}},
        }

        for name, partial in results:
            for key in (
                "organization",
                "whois",
                "asn",
                "dns",
                "certificates",
                "cloud",
                "related_domains",
            ):
                if key not in partial:
                    continue
                val = partial[key]
                if isinstance(val, list):
                    merged[key].extend(val)
                elif isinstance(val, dict) and val:
                    if key == "organization":
                        merged[key] = {**merged[key], **val}
                    else:
                        merged[key] = {**merged.get(key, {}), **val}
            meta = partial.get("metadata") or {}
            adapter_meta = meta.get(name) or meta
            if isinstance(adapter_meta, dict):
                adapter_meta = {
                    **adapter_meta,
                    "execution_time_ms": timings.get(name, 0),
                }
            merged["metadata"]["adapters"][name] = adapter_meta

        if target.kind == TargetKind.DOMAIN and not merged["asn"]:
            ips = [
                r["value"].split()[0]
                for r in merged["dns"]
                if r.get("type") in {"A", "AAAA"} and r.get("value")
            ]
            for ip in ips[:3]:
                t0 = time.perf_counter()
                extra = await self._asn.gather(
                    TargetInput(
                        value=ip,
                        kind=TargetKind.IP,
                        organization_name=target.organization_name,
                    )
                )
                timings["asn"] = timings.get("asn", 0) + (time.perf_counter() - t0) * 1000
                merged["asn"].extend(extra.get("asn") or [])

        t0 = time.perf_counter()
        cloud_part = self._cloud.enrich(
            dns_records=merged["dns"],
            whois=merged["whois"],
            asn=merged["asn"],
        )
        timings["cloud"] = (time.perf_counter() - t0) * 1000
        merged["cloud"] = cloud_part.get("cloud") or []
        merged["metadata"]["adapters"]["cloud"] = {
            **((cloud_part.get("metadata") or {}).get("cloud") or {}),
            "execution_time_ms": timings["cloud"],
        }

        org_part = self._org.enrich(
            seed=merged.get("organization") or {},
            whois=merged.get("whois") or {},
            asn=merged.get("asn") or [],
            related_domains=merged.get("related_domains") or [],
            cloud=merged.get("cloud") or [],
        )
        merged["organization"] = org_part.get("organization") or {}
        merged["metadata"]["adapters"]["organization"] = (org_part.get("metadata") or {}).get(
            "organization"
        )

        merged["related_domains"] = sorted(set(merged["related_domains"]))
        seen = set()
        uniq_asn = []
        for a in merged["asn"]:
            key = a.get("asn")
            if key in seen:
                continue
            seen.add(key)
            uniq_asn.append(a)
        merged["asn"] = uniq_asn

        legacy_confidence = score_profile(merged)
        completed = datetime.now(timezone.utc)
        asset_obj = assemble_asset_intelligence(
            target=target,
            merged=merged,
            legacy_confidence=legacy_confidence,
            job_id=job_id,
            started_at=started,
            completed_at=completed,
            timings=timings,
            cache_hit=bool((merged.get("metadata") or {}).get("cache_hit")),
        )
        payload = asset_obj.to_legacy_profile_dict()
        return IntelligenceProfile(
            target=payload.get("target") or merged["target"],
            organization=payload.get("organization") or {},
            whois=payload.get("whois") or {},
            asn=payload.get("asn") or [],
            dns=payload.get("dns") or [],
            certificates=payload.get("certificates") or [],
            cloud=payload.get("cloud") or [],
            related_domains=payload.get("related_domains") or [],
            metadata=payload.get("metadata") or {},
            confidence_score=float(payload.get("confidence_score") or legacy_confidence),
            enriched=payload,
        )
