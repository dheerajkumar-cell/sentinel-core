"""Optional passive OSINT adapters — enabled only when API keys are configured."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.domain.entities.profile import TargetInput, TargetKind
from app.infrastructure.adapters.base import IntelligenceAdapter
from app.infrastructure.http.client import HttpClient


class PassiveOsintAdapter(IntelligenceAdapter):
    name = "passive_osint"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def gather(self, target: TargetInput) -> dict[str, Any]:
        results: dict[str, Any] = {"providers": {}}

        results["providers"]["shodan"] = await self._maybe_shodan(target)
        results["providers"]["censys"] = await self._maybe_censys(target)
        results["providers"]["urlscan"] = {
            "enabled": False,
            "reason": "missing_api_key_or_not_configured",
            "note": "Set URLSCAN_API_KEY to enable",
        }
        results["providers"]["threatfox"] = {
            "enabled": False,
            "reason": "missing_api_key_or_not_configured",
            "note": "Public ThreatFox query hook reserved",
        }
        results["providers"]["virustotal"] = {
            "enabled": False,
            "reason": "missing_api_key_or_not_configured",
            "note": "Set VIRUSTOTAL_API_KEY to enable",
        }
        results["providers"]["securitytrails"] = {
            "enabled": False,
            "reason": "missing_api_key_or_not_configured",
            "note": "Set SECURITYTRAILS_API_KEY to enable",
        }
        results["providers"]["fofa"] = {
            "enabled": False,
            "reason": "missing_api_key_or_not_configured",
        }
        results["providers"]["binaryedge"] = {
            "enabled": False,
            "reason": "missing_api_key_or_not_configured",
        }
        results["public_datasets"] = {
            "note": "Extension point for passive datasets (no active scanning).",
            "hooks": ["common_crawl_index", "urlscan_public", "threatfox_optional"],
        }
        return {"metadata": {"passive_osint": results}}

    async def _maybe_shodan(self, target: TargetInput) -> dict[str, Any]:
        if not self._settings.shodan_api_key or target.kind not in {
            TargetKind.DOMAIN,
            TargetKind.IP,
        }:
            return {"enabled": False, "reason": "missing_api_key"}
        base = self._settings.shodan_base_url.rstrip("/")
        key = self._settings.shodan_api_key
        if target.kind == TargetKind.IP:
            data = await self._http.get_json(
                f"{base}/shodan/host/{target.value}",
                params={"key": key},
            )
        else:
            data = await self._http.get_json(
                f"{base}/dns/domain/{target.value}",
                params={"key": key},
            )
        return {"enabled": True, "data": data or {}, "note": "Passive host/DNS intel only"}

    async def _maybe_censys(self, target: TargetInput) -> dict[str, Any]:
        if not (
            self._settings.censys_api_id
            and self._settings.censys_api_secret
            and target.kind in {TargetKind.DOMAIN, TargetKind.IP}
        ):
            return {"enabled": False, "reason": "missing_api_key"}
        base = self._settings.censys_base_url.rstrip("/")
        auth = (self._settings.censys_api_id, self._settings.censys_api_secret)
        q = (
            f"services.tls.certificates.leaf.names: {target.value}"
            if target.kind == TargetKind.DOMAIN
            else f"ip: {target.value}"
        )
        data = await self._http.get_json(
            f"{base}/hosts/search",
            params={"q": q, "per_page": 25},
            auth=auth,
        )
        return {"enabled": True, "data": data or {}, "note": "Passive certificate/host search only"}
