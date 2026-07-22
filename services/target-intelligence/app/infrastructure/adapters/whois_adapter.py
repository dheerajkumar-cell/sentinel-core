"""WHOIS / RDAP intelligence adapter."""

from __future__ import annotations

import asyncio
from typing import Any, Optional

import whois

from app.core.config import Settings
from app.domain.entities.profile import TargetInput, TargetKind
from app.infrastructure.adapters.base import IntelligenceAdapter
from app.infrastructure.http.client import HttpClient
from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class WhoisIntelligenceAdapter(IntelligenceAdapter):
    name = "whois"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def gather(self, target: TargetInput) -> dict[str, Any]:
        if target.kind not in {TargetKind.DOMAIN, TargetKind.IP, TargetKind.CIDR}:
            return {"whois": {}, "metadata": {"whois": {"skipped": True}}}

        query = target.value.split("/")[0] if target.kind == TargetKind.CIDR else target.value
        rdap = await self._rdap(query)
        classic = await asyncio.to_thread(self._whois_sync, query)
        merged = {**classic, **{k: v for k, v in rdap.items() if v}}
        return {
            "whois": merged,
            "organization": self._org_hint(merged, target.organization_name),
            "metadata": {
                "whois": {
                    "sources": [s for s, ok in (("rdap", bool(rdap)), ("whois", bool(classic))) if ok]
                }
            },
        }

    async def _rdap(self, query: str) -> dict[str, Any]:
        base = self._settings.rdap_base_url.rstrip("/")
        # rdap.org redirects; try domain then ip
        for path in (f"/domain/{query}", f"/ip/{query}"):
            data = await self._http.get_json(f"{base}{path}")
            if isinstance(data, dict):
                return self._normalize_rdap(data)
        return {}

    def _whois_sync(self, query: str) -> dict[str, Any]:
        try:
            raw = whois.whois(query)
        except Exception as exc:
            logger.info("whois_lookup_failed", query=query, error=str(exc))
            return {}
        if raw is None:
            return {}

        def _first(val: Any) -> Any:
            if isinstance(val, (list, tuple)):
                return val[0] if val else None
            return val

        return {
            "registrar": _first(getattr(raw, "registrar", None)),
            "registration_date": str(_first(getattr(raw, "creation_date", None)) or ""),
            "expiration_date": str(_first(getattr(raw, "expiration_date", None)) or ""),
            "registrant": _first(getattr(raw, "name", None))
            or _first(getattr(raw, "org", None)),
            "organization": _first(getattr(raw, "org", None)),
            "name_servers": list(getattr(raw, "name_servers", None) or []),
            "country": _first(getattr(raw, "country", None)),
            "emails": list(getattr(raw, "emails", None) or [])
            if not isinstance(getattr(raw, "emails", None), str)
            else [getattr(raw, "emails")],
            "status": list(getattr(raw, "status", None) or [])
            if not isinstance(getattr(raw, "status", None), str)
            else [getattr(raw, "status")],
        }

    def _normalize_rdap(self, data: dict[str, Any]) -> dict[str, Any]:
        entities = data.get("entities") or []
        registrant = None
        org = None
        country = None
        for ent in entities:
            roles = ent.get("roles") or []
            vcard = ent.get("vcardArray") or []
            name = None
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if item and item[0] == "fn":
                        name = item[3]
                    if item and item[0] == "adr" and isinstance(item[3], list) and len(item[3]) >= 7:
                        country = item[3][6] or country
            if "registrant" in roles:
                registrant = name or registrant
            if "registrar" in roles or True:
                org = org or name
        events = {e.get("eventAction"): e.get("eventDate") for e in (data.get("events") or [])}
        ns = []
        for n in data.get("nameservers") or []:
            if isinstance(n, dict) and n.get("ldhName"):
                ns.append(n["ldhName"])
        return {
            "registrar": org,
            "registration_date": events.get("registration") or "",
            "expiration_date": events.get("expiration") or "",
            "registrant": registrant,
            "organization": org,
            "name_servers": ns,
            "country": country,
            "rdap_handle": data.get("handle"),
            "rdap_status": data.get("status") or [],
        }

    def _org_hint(self, whois_data: dict[str, Any], org_name: Optional[str]) -> dict[str, Any]:
        return {
            "name": org_name or whois_data.get("organization") or whois_data.get("registrant"),
            "country": whois_data.get("country"),
            "source": "whois",
        }
