"""WhatWeb — technology fingerprinting (Wappalyzer reserved as future plugin)."""

from __future__ import annotations

import json
import re
from typing import Any, Optional
from urllib.parse import urlparse

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import run_cmd, which

_HTTP_SCHEMES = {"http", "https"}


def authorized_whatweb_url(context: PluginContext) -> Optional[str]:
    """Return the HTTP(S) URL already discovered by httpx, if in-scope.

    Never invents a URL. WhatWeb must only run against pipeline-authorized
    HTTP services (orchestrator gates on httpx success; this double-checks).
    """
    raw = context.settings.get("http_url")
    if not raw:
        http = context.settings.get("http") or {}
        raw = http.get("url") if isinstance(http, dict) else None
    if not raw:
        return None
    url = str(raw).strip()
    parsed = urlparse(url)
    if parsed.scheme.lower() not in _HTTP_SCHEMES or not parsed.netloc:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    expected = (context.hostname or "").lower().rstrip(".")
    if expected and host and host != expected and not host.endswith("." + expected):
        # Allow IP literals in netloc when hostname is a name (httpx may use IP).
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            return None
    return url


def _first_string(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, list):
        for item in value:
            if item is None:
                continue
            text = str(item).strip()
            if text:
                return text
        return None
    text = str(value).strip()
    return text or None


def parse_whatweb_json(payload: str) -> list[dict[str, Any]]:
    """Parse WhatWeb ``--log-json=-`` output into TechnologyInfo-shaped dicts."""
    text = (payload or "").strip()
    if not text:
        return []

    parsed: Any = None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        rows: list[Any] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                rows.append(obj)
            elif isinstance(obj, list):
                rows.extend(obj)
        parsed = rows

    if isinstance(parsed, dict):
        rows_list = [parsed]
    elif isinstance(parsed, list):
        rows_list = [r for r in parsed if isinstance(r, dict)]
    else:
        return []

    techs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows_list:
        plugins = row.get("plugins")
        if not isinstance(plugins, dict):
            continue
        for name, meta in plugins.items():
            tech_name = str(name).strip()
            if not tech_name:
                continue
            # Skip low-value metadata plugins; keep real stack fingerprints.
            if tech_name.lower() in {"title", "country", "ip"}:
                continue
            version = None
            confidence = 0.7
            categories: list[str] = []
            if isinstance(meta, dict):
                version = _first_string(meta.get("version"))
                if meta.get("certainty") is not None:
                    try:
                        confidence = min(1.0, float(meta["certainty"]) / 100.0)
                    except (TypeError, ValueError):
                        pass
                cat = meta.get("category") or meta.get("categories")
                if isinstance(cat, list):
                    categories = [str(c) for c in cat if c]
                elif cat:
                    categories = [str(cat)]
            key = tech_name.lower()
            if key in seen:
                continue
            seen.add(key)
            techs.append(
                {
                    "name": tech_name,
                    "version": version,
                    "confidence": confidence,
                    "categories": categories,
                    "source": "whatweb",
                }
            )
    return techs


class WhatWebPlugin(InfraPlugin):
    name = "whatweb"
    version = "0.6.4"
    requires_binary = "whatweb"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        url = authorized_whatweb_url(context)
        if not url:
            result.skipped = True
            result.skipped_reason = "no authorized http(s) url from httpx"
            result.mark_done()
            return result

        binary = which("whatweb")
        if not binary:
            # Header/title heuristic fallback — still normalized tech objects.
            # httpx technologies are merged by the orchestrator even if this
            # returns empty; heuristics only fill gaps when the binary is absent.
            techs = self._heuristic_from_context(context)
            if not techs:
                result.skipped = True
                result.skipped_reason = "whatweb binary not found"
                result.mark_done()
                return result
            result.normalized = {"technologies": techs}
            result.mark_done()
            return result

        aggression = str(getattr(self._settings, "whatweb_aggression", 3) or 3)
        timeout = float(
            getattr(self._settings, "whatweb_timeout_seconds", None)
            or self._settings.plugin_timeout_seconds
        )
        args = [binary, "--log-json=-", "-a", aggression, "--no-errors", url]
        code, out, err = await run_cmd(args, timeout=timeout)

        if code == 124:
            result.error = "timeout"
            result.normalized = {"technologies": []}
            result.mark_done()
            return result

        techs = parse_whatweb_json(out)
        if not techs and code not in (0, 1):
            result.error = (err or out)[:300] or f"whatweb exit {code}"
            # Empty list — orchestrator keeps httpx / nmap tech hints.
            result.normalized = {"technologies": []}
            result.mark_done()
            return result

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
