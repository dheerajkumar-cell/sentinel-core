"""ASN intelligence via BGPView (configurable base URL)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from app.core.config import Settings
from app.domain.entities.profile import TargetInput, TargetKind
from app.infrastructure.adapters.base import IntelligenceAdapter
from app.infrastructure.http.client import HttpClient


class AsnIntelligenceAdapter(IntelligenceAdapter):
    name = "asn"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def gather(self, target: TargetInput) -> dict[str, Any]:
        base = self._settings.bgpview_base_url.rstrip("/")
        asns: list[dict[str, Any]] = []

        if target.kind == TargetKind.ASN:
            asn_num = self._parse_asn(target.value)
            if asn_num is None:
                return {"asn": [], "metadata": {"asn": {"error": "invalid_asn"}}}
            detail = await self._http.get_json(f"{base}/asn/{asn_num}")
            prefixes = await self._http.get_json(f"{base}/asn/{asn_num}/prefixes")
            asns.append(self._normalize_asn(asn_num, detail, prefixes))
        elif target.kind in {TargetKind.IP, TargetKind.CIDR}:
            ip = target.value.split("/")[0]
            if not self._is_ip(ip):
                return {"asn": [], "metadata": {"asn": {"skipped": True}}}
            data = await self._http.get_json(f"{base}/ip/{ip}")
            asns.extend(self._from_ip(data))
        elif target.kind == TargetKind.DOMAIN:
            # ASN for domains is deferred to IPs discovered via DNS — empty here
            return {"asn": [], "metadata": {"asn": {"note": "resolved_via_dns_ips_later"}}}

        return {
            "asn": [a for a in asns if a],
            "organization": self._org_from_asns(asns, target.organization_name),
            "metadata": {"asn": {"count": len(asns)}},
        }

    def _normalize_asn(self, asn_num: int, detail: Any, prefixes: Any) -> dict[str, Any]:
        d = (detail or {}).get("data") if isinstance(detail, dict) else None
        p = (prefixes or {}).get("data") if isinstance(prefixes, dict) else None
        d = d or {}
        p = p or {}
        ipv4 = [x.get("prefix") for x in (p.get("ipv4_prefixes") or []) if x.get("prefix")]
        ipv6 = [x.get("prefix") for x in (p.get("ipv6_prefixes") or []) if x.get("prefix")]
        return {
            "asn": asn_num,
            "name": d.get("name") or d.get("description_short"),
            "description": d.get("description_full") or d.get("description_short"),
            "country": d.get("country_code"),
            "owner": d.get("name"),
            "cidr_blocks": ipv4 + ipv6,
            "ip_ranges": ipv4[:50],
        }

    def _from_ip(self, data: Any) -> list[dict[str, Any]]:
        if not isinstance(data, dict):
            return []
        payload = data.get("data") or {}
        prefixes = payload.get("prefixes") or []
        out: list[dict[str, Any]] = []
        for pref in prefixes:
            asn = (pref.get("asn") or {})
            asn_num = asn.get("asn")
            if asn_num is None:
                continue
            out.append(
                {
                    "asn": asn_num,
                    "name": asn.get("name"),
                    "description": asn.get("description"),
                    "country": asn.get("country_code"),
                    "owner": asn.get("name"),
                    "cidr_blocks": [pref.get("prefix")] if pref.get("prefix") else [],
                    "ip_ranges": [pref.get("prefix")] if pref.get("prefix") else [],
                    "matched_prefix": pref.get("prefix"),
                }
            )
        return out

    def _org_from_asns(self, asns: list[dict[str, Any]], org_name: str | None) -> dict[str, Any]:
        if not asns:
            return {"name": org_name} if org_name else {}
        first = asns[0]
        return {
            "name": org_name or first.get("owner") or first.get("name"),
            "country": first.get("country"),
            "known_asns": [a.get("asn") for a in asns if a.get("asn") is not None],
            "source": "asn",
        }

    def _parse_asn(self, value: str) -> int | None:
        m = re.match(r"^(?:AS)?(\d+)$", value.strip(), re.I)
        return int(m.group(1)) if m else None

    def _is_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False
