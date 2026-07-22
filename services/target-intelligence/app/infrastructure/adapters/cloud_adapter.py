"""Cloud / CDN / platform identification from passive DNS/WHOIS/ASN hints."""

from __future__ import annotations

from typing import Any

from app.domain.entities.profile import TargetInput
from app.infrastructure.adapters.base import IntelligenceAdapter

PROVIDER_PATTERNS: list[tuple[str, tuple[str, ...], str]] = [
    ("AWS", ("amazonaws.com", "awsglobalaccelerator.com", "cloudfront.net", "aws.", "awsdns"), "cloud"),
    ("Azure", ("azure", "microsoft", "azurefd.net", "azureedge.net", "trafficmanager.net"), "cloud"),
    ("Google Cloud", ("googleusercontent.com", "googleapis.com", "appspot.com", "gcp.", "googlehosted"), "cloud"),
    ("Cloudflare", ("cloudflare", "cf-"), "cdn"),
    ("Fastly", ("fastly", "fastly.net"), "cdn"),
    ("Akamai", ("akamai", "akamaiedge.net", "edgekey.net", "akamaitechnologies"), "cdn"),
    ("DigitalOcean", ("digitalocean", "ondigitalocean"), "cloud"),
    ("Oracle Cloud", ("oraclecloud", "oci."), "cloud"),
    ("Other CDN", ("incapsula", "stackpath", "cdn77", "keycdn", "bunnycdn"), "cdn"),
]


class CloudIntelligenceAdapter(IntelligenceAdapter):
    name = "cloud"

    async def gather(self, target: TargetInput) -> dict[str, Any]:
        return {"cloud": [], "metadata": {"cloud": {"deferred": True}}}

    def enrich(
        self,
        *,
        dns_records: list[dict[str, Any]],
        whois: dict[str, Any],
        asn: list[dict[str, Any]],
    ) -> dict[str, Any]:
        haystack_parts: list[str] = []
        for rr in dns_records:
            haystack_parts.append(str(rr.get("value") or "").lower())
            haystack_parts.append(str(rr.get("name") or "").lower())
        for key in ("name_servers", "registrar", "organization"):
            val = whois.get(key)
            if isinstance(val, list):
                haystack_parts.extend(str(v).lower() for v in val)
            elif val:
                haystack_parts.append(str(val).lower())
        for a in asn:
            haystack_parts.append(str(a.get("name") or "").lower())
            haystack_parts.append(str(a.get("description") or "").lower())
            haystack_parts.append(str(a.get("owner") or "").lower())

        haystack = " ".join(haystack_parts)
        found: list[dict[str, Any]] = []
        for provider, needles, category in PROVIDER_PATTERNS:
            hits = [n for n in needles if n in haystack]
            if hits:
                found.append(
                    {
                        "provider": provider,
                        "service": category,
                        "confidence": min(0.95, 0.45 + 0.1 * len(hits)),
                        "evidence": hits[:5],
                        "category": category,
                    }
                )
        return {
            "cloud": found,
            "metadata": {"cloud": {"count": len(found), "method": "passive_fingerprint"}},
        }
