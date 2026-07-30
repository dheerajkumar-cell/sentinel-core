"""WhatWeb — technology fingerprinting (Wappalyzer reserved as future plugin)."""

from __future__ import annotations

import json
import re
from typing import Any

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import run_cmd, which


class WhatWebPlugin(InfraPlugin):
    name = "whatweb"
    version = "1.0.0"
    requires_binary = "whatweb"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        binary = which("whatweb")
        url = context.settings.get("http_url") or f"https://{context.hostname}"

        if not binary:
            # Header/title heuristic fallback — still normalized tech objects
            techs = self._heuristic_from_context(context)
            if not techs:
                result.skipped = True
                result.skipped_reason = "whatweb binary not found"
                result.mark_done()
                return result
            result.normalized = {"technologies": techs}
            result.mark_done()
            return result

        args = [binary, "--log-json=-", "-a", "3", "--no-errors", url]
        code, out, err = await run_cmd(args, timeout=self._settings.plugin_timeout_seconds)
        techs: list[dict[str, Any]] = []
        # WhatWeb may emit a JSON array or line-delimited objects
        payload = out.strip()
        parsed: Any = None
        try:
            parsed = json.loads(payload) if payload else None
        except json.JSONDecodeError:
            for line in payload.splitlines():
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        parsed = [obj] if parsed is None else list(parsed) + [obj]
                except json.JSONDecodeError:
                    continue

        rows = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
        for row in rows:
            plugins = row.get("plugins") if isinstance(row, dict) else None
            if not isinstance(plugins, dict):
                continue
            for name, meta in plugins.items():
                version = None
                confidence = 0.7
                categories: list[str] = []
                if isinstance(meta, dict):
                    vers = meta.get("version")
                    if isinstance(vers, list) and vers:
                        version = str(vers[0])
                    elif vers:
                        version = str(vers)
                    if meta.get("certainty") is not None:
                        try:
                            confidence = min(1.0, float(meta["certainty"]) / 100.0)
                        except (TypeError, ValueError):
                            pass
                techs.append(
                    {
                        "name": str(name),
                        "version": version,
                        "confidence": confidence,
                        "categories": categories,
                        "source": "whatweb",
                    }
                )

        if not techs and code not in (0, 1):
            result.error = err[:300] or f"whatweb exit {code}"
        result.normalized = {"technologies": techs}
        result.mark_done()
        return result

    def _heuristic_from_context(self, context: PluginContext) -> list[dict[str, Any]]:
        http = context.settings.get("http") or {}
        headers = {str(k).lower(): str(v) for k, v in (http.get("headers") or {}).items()}
        techs: list[dict[str, Any]] = []
        server = http.get("server") or headers.get("server")
        if server:
            techs.append(
                {
                    "name": server.split("/")[0],
                    "version": server.split("/")[1] if "/" in server else None,
                    "confidence": 0.6,
                    "categories": ["Web Server"],
                    "source": "header-heuristic",
                }
            )
        powered = headers.get("x-powered-by")
        if powered:
            techs.append(
                {
                    "name": powered.split("/")[0],
                    "version": powered.split("/")[1] if "/" in powered else None,
                    "confidence": 0.55,
                    "categories": ["Programming Language"],
                    "source": "header-heuristic",
                }
            )
        for name in http.get("technologies") or []:
            techs.append(
                {
                    "name": str(name),
                    "version": None,
                    "confidence": 0.5,
                    "categories": [],
                    "source": "httpx",
                }
            )
        # Simple body/title hints already collected upstream
        title = (http.get("title") or "").lower()
        if "wordpress" in title:
            techs.append(
                {
                    "name": "WordPress",
                    "version": None,
                    "confidence": 0.4,
                    "categories": ["CMS"],
                    "source": "title-heuristic",
                }
            )
        cf = headers.get("cf-ray") or headers.get("server", "").lower()
        if "cloudflare" in str(cf).lower() or headers.get("cf-ray"):
            techs.append(
                {
                    "name": "Cloudflare",
                    "version": None,
                    "confidence": 0.75,
                    "categories": ["CDN", "Reverse Proxy"],
                    "source": "header-heuristic",
                }
            )
        # Dedup by name
        seen: set[str] = set()
        uniq = []
        for t in techs:
            key = t["name"].lower()
            if key in seen:
                continue
            seen.add(key)
            uniq.append(t)
        return uniq


class WappalyzerPlugin(InfraPlugin):
    """Future plugin stub — reserved slot, skipped until binary/API is configured."""

    name = "wappalyzer"
    version = "0.0.0"
    requires_binary = "wappalyzer"

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        result.skipped = True
        result.skipped_reason = "future plugin — not enabled"
        result.mark_done()
        return result
