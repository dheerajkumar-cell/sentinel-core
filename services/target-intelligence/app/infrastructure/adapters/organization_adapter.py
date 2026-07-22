"""Organization intelligence — aggregates known domains/IPs/ASNs/brands."""

from __future__ import annotations

from typing import Any

from app.domain.entities.profile import TargetInput
from app.infrastructure.adapters.base import IntelligenceAdapter


class OrganizationIntelligenceAdapter(IntelligenceAdapter):
    name = "organization"

    async def gather(self, target: TargetInput) -> dict[str, Any]:
        # Base stub; enrich() builds the org profile after other adapters run.
        return {
            "organization": {
                "name": target.organization_name,
                "input_kind": target.kind.value,
                "input_value": target.value,
            },
            "metadata": {"organization": {"phase": "seed"}},
        }

    def enrich(
        self,
        *,
        seed: dict[str, Any],
        whois: dict[str, Any],
        asn: list[dict[str, Any]],
        related_domains: list[str],
        cloud: list[dict[str, Any]],
    ) -> dict[str, Any]:
        name = (
            seed.get("name")
            or whois.get("organization")
            or whois.get("registrant")
            or (asn[0].get("owner") if asn else None)
        )
        brands = []
        if name:
            brands.append(str(name))
        org = {
            "name": name,
            "country": whois.get("country") or (asn[0].get("country") if asn else None),
            "known_domains": sorted(set(related_domains))[:200],
            "known_asns": [a.get("asn") for a in asn if a.get("asn") is not None],
            "known_ip_ranges": [],
            "brand_names": brands,
            "cloud_providers": [c.get("provider") for c in cloud],
            "company_metadata": {
                "registrar": whois.get("registrar"),
                "name_servers": whois.get("name_servers") or [],
            },
        }
        for a in asn:
            org["known_ip_ranges"].extend(a.get("cidr_blocks") or [])
        org["known_ip_ranges"] = sorted(set(org["known_ip_ranges"]))[:200]
        return {
            "organization": org,
            "metadata": {"organization": {"phase": "enriched"}},
        }
