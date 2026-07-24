"""httpx — HTTP probing plugin (binary preferred, Python fallback)."""

from __future__ import annotations

import hashlib
import time
from typing import Any
from urllib.parse import urljoin

import httpx

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import parse_json_lines, run_cmd, which


class HttpxPlugin(InfraPlugin):
    name = "httpx"
    version = "1.0.0"
    requires_binary = "httpx"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    def _candidate_urls(self, context: PluginContext) -> list[str]:
        host = context.hostname
        # Prefer HTTP/HTTPS-confirmed ports (post-Nmap). Fall back to open ports,
        # then to the classic web pair — never probe arbitrary non-web ports first.
        ports = list(context.http_ports) if context.http_ports else []
        if not ports:
            # Only treat common web ports from the open list as HTTP candidates
            webish = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443}
            ports = [p for p in (context.open_ports or []) if p in webish]
        if not ports:
            ports = [80, 443]
        urls: list[str] = []
        for port in ports:
            if port in (443, 8443, 9443):
                urls.append(f"https://{host}:{port}" if port != 443 else f"https://{host}")
            elif port in (80, 8080, 8000, 8008, 8888):
                urls.append(f"http://{host}:{port}" if port != 80 else f"http://{host}")
            else:
                # Unknown web-ish port from Nmap http/https service — try both
                urls.append(f"https://{host}:{port}")
                urls.append(f"http://{host}:{port}")
        # Deduplicate preserving order
        seen: set[str] = set()
        out = []
        for u in urls:
            if u not in seen:
                seen.add(u)
                out.append(u)
        return out[:12]

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        binary = which("httpx")
        urls = self._candidate_urls(context)
        if not urls:
            result.skipped = True
            result.skipped_reason = "no HTTP candidate URLs"
            result.mark_done()
            return result

        if binary:
            args = [
                binary,
                "-silent",
                "-json",
                "-title",
                "-tech-detect",
                "-status-code",
                "-content-length",
                "-web-server",
                "-follow-redirects",
                "-timeout",
                str(int(self._settings.http_timeout_seconds)),
            ]
            code, out, err = await run_cmd(
                args,
                timeout=self._settings.plugin_timeout_seconds,
                input_text="\n".join(urls),
                retries=getattr(self._settings, "plugin_retries", 0),
                retry_delay_seconds=getattr(
                    self._settings, "plugin_retry_delay_seconds", 1.0
                ),
            )
            rows = parse_json_lines(out)
            if rows:
                best = max(rows, key=lambda r: int(r.get("status_code") or r.get("status-code") or 0))
                result.normalized = self._normalize_binary_row(best)
                result.mark_done()
                return result
            if code not in (0, 1):
                # Fall through to Python probe
                pass

        # Python httpx fallback (still infrastructure-only; no vuln checks)
        try:
            normalized = await self._python_probe(urls)
            if normalized:
                result.normalized = normalized
            else:
                result.skipped = True
                result.skipped_reason = "no HTTP responses"
        except Exception as exc:  # noqa: BLE001
            result.error = str(exc)[:300]
        result.mark_done()
        return result

    def _normalize_binary_row(self, row: dict[str, Any]) -> dict[str, Any]:
        status = row.get("status_code") or row.get("status-code")
        headers = row.get("header") or row.get("headers") or {}
        if isinstance(headers, list):
            headers = {str(i): str(h) for i, h in enumerate(headers)}
        if not isinstance(headers, dict):
            headers = {}
        techs = row.get("tech") or row.get("technologies") or []
        if isinstance(techs, str):
            techs = [techs]
        return {
            "http": {
                "status": int(status) if status is not None else None,
                "title": row.get("title"),
                "headers": {str(k): str(v) for k, v in headers.items()},
                "cookies": [],
                "technologies": [str(t) for t in techs],
                "redirects": list(row.get("chain") or row.get("redirects") or []),
                "response_time_ms": row.get("time") or row.get("response_time"),
                "http_version": row.get("http2") and "HTTP/2" or row.get("http_version"),
                "https": str(row.get("url") or "").startswith("https"),
                "content_length": row.get("content_length") or row.get("content-length"),
                "content_type": headers.get("content-type") or headers.get("Content-Type"),
                "server": row.get("webserver") or headers.get("server") or headers.get("Server"),
                "favicon_hash": str(row.get("favicon") or row.get("favicon_hash") or "") or None,
                "url": row.get("url"),
            }
        }

    async def _python_probe(self, urls: list[str]):
        from typing import Optional

        timeout = httpx.Timeout(self._settings.http_timeout_seconds)
        async with httpx.AsyncClient(
            follow_redirects=True,
            verify=False,
            timeout=timeout,
            headers={"User-Agent": "Argus-InfrastructureDiscovery/1.0"},
        ) as client:
            for url in urls:
                started = time.perf_counter()
                try:
                    resp = await client.get(url)
                except Exception:
                    continue
                elapsed = (time.perf_counter() - started) * 1000
                title = None
                text = resp.text[:20000] if resp.text else ""
                m = __import__("re").search(
                    r"<title[^>]*>(.*?)</title>", text, __import__("re").I | __import__("re").S
                )
                if m:
                    title = " ".join(m.group(1).split())[:200]
                favicon_hash = None
                try:
                    fav = await client.get(urljoin(str(resp.url), "/favicon.ico"))
                    if fav.status_code == 200 and fav.content:
                        favicon_hash = hashlib.md5(fav.content).hexdigest()
                except Exception:
                    pass
                server = resp.headers.get("server")
                techs: list[str] = []
                if server:
                    techs.append(server)
                powered = resp.headers.get("x-powered-by")
                if powered:
                    techs.append(powered)
                result: Optional[dict[str, Any]] = {
                    "http": {
                        "status": resp.status_code,
                        "title": title,
                        "headers": {k: v for k, v in resp.headers.items()},
                        "cookies": [f"{c[0]}={c[1]}" for c in resp.cookies.items()],
                        "technologies": techs,
                        "redirects": [str(r.url) for r in resp.history],
                        "response_time_ms": round(elapsed, 2),
                        "http_version": f"HTTP/{resp.http_version}" if resp.http_version else None,
                        "https": str(resp.url).startswith("https"),
                        "content_length": int(resp.headers.get("content-length") or len(resp.content)),
                        "content_type": resp.headers.get("content-type"),
                        "server": server,
                        "favicon_hash": favicon_hash,
                        "url": str(resp.url),
                    }
                }
                return result
        return None
