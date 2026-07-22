"""Certificate Transparency intelligence via crt.sh (configurable)."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.domain.entities.profile import TargetInput, TargetKind
from app.infrastructure.adapters.base import IntelligenceAdapter
from app.infrastructure.http.client import HttpClient


class CertificateIntelligenceAdapter(IntelligenceAdapter):
    name = "certificates"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def gather(self, target: TargetInput) -> dict[str, Any]:
        if target.kind != TargetKind.DOMAIN:
            return {"certificates": [], "related_domains": [], "metadata": {"certificates": {"skipped": True}}}

        domain = target.value.strip(".").lower()
        base = self._settings.crt_sh_base_url.rstrip("/")
        raw = await self._http.get_json(
            f"{base}/",
            params={"q": f"%.{domain}", "output": "json"},
        )
        if raw is None:
            # fallback exact
            raw = await self._http.get_json(
                f"{base}/",
                params={"q": domain, "output": "json"},
            )
        if not isinstance(raw, list):
            return {
                "certificates": [],
                "related_domains": [],
                "metadata": {"certificates": {"error": "unavailable"}},
            }

        certs: list[dict[str, Any]] = []
        related: set[str] = set()
        for row in raw[:200]:
            if not isinstance(row, dict):
                continue
            name_value = (row.get("name_value") or "").strip()
            names = [n.strip().lower() for n in name_value.split("\n") if n.strip()]
            wildcard = any(n.startswith("*.") for n in names)
            for n in names:
                related.add(n.lstrip("*.").lower())
            certs.append(
                {
                    "id": row.get("id"),
                    "issuer": row.get("issuer_name"),
                    "not_before": row.get("not_before"),
                    "not_after": row.get("not_after"),
                    "common_name": row.get("common_name"),
                    "name_value": names,
                    "wildcard": wildcard,
                    "serial_number": row.get("serial_number"),
                }
            )

        related.discard(domain)
        return {
            "certificates": certs,
            "related_domains": sorted(related)[:500],
            "metadata": {"certificates": {"count": len(certs), "source": "crt.sh"}},
        }
