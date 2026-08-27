"""httpx — HTTP probing plugin (ProjectDiscovery binary preferred, Python fallback)."""

from __future__ import annotations

import hashlib
import re
import time
from typing import Any, Optional
from urllib.parse import urljoin

import httpx

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import parse_json_lines, run_cmd, which

_WEBISH_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443}


def _as_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            if isinstance(item, dict):
                loc = item.get("url") or item.get("location") or item.get("request")
                if loc:
                    out.append(str(loc))
            else:
                text = str(item).strip()
                if text:
                    out.append(text)
        return out
    return [str(value)]


def _parse_time_ms(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().lower()
    try:
        if text.endswith("ms"):
            return float(text[:-2])
        if text.endswith("s") and not text.endswith("ms"):
            return float(text[:-1]) * 1000.0
        return float(text)
    except ValueError:
        return None


def _headers_map(value: Any) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    if isinstance(value, list):
        return {str(i): str(h) for i, h in enumerate(value)}
    return {}


def _first_ip(row: dict[str, Any]) -> Optional[str]:
    host_ip = row.get("host_ip") or row.get("ip")
    if isinstance(host_ip, str) and host_ip.strip():
        return host_ip.strip()
    if isinstance(host_ip, list) and host_ip:
        return str(host_ip[0])
    records = row.get("a") or row.get("A")
    if isinstance(records, list) and records:
        return str(records[0])
    if isinstance(records, str) and records.strip():
        return records.strip()
    return None


def normalize_httpx_row(row: dict[str, Any]) -> dict[str, Any]:
    """Map ProjectDiscovery httpx JSONL into the HttpInfo-shaped dict."""
    status = row.get("status_code") or row.get("status-code")
    headers = _headers_map(row.get("header") or row.get("headers"))
    techs = row.get("tech") or row.get("technologies") or []
    if isinstance(techs, str):
        techs = [techs]
    url = str(row.get("url") or "")
    scheme = row.get("scheme") or (
        "https" if url.lower().startswith("https://") else "http" if url else None
    )
    port = _as_int(row.get("port"))
    if port is None and url:
        if url.lower().startswith("https://"):
            port = 443
        elif url.lower().startswith("http://"):
            port = 80
    tls_meta = row.get("tls") if isinstance(row.get("tls"), dict) else None
    http: dict[str, Any] = {
        "status": _as_int(status),
        "title": row.get("title"),
        "headers": headers,
        "cookies": [],
        "technologies": [str(t) for t in techs if t],
        "redirects": _as_str_list(row.get("chain") or row.get("redirects") or row.get("location")),
        "response_time_ms": _parse_time_ms(row.get("time") or row.get("response_time")),
        "http_version": (
            "HTTP/2"
            if row.get("http2")
            else row.get("http_version") or row.get("http-version")
        ),
        "https": (str(scheme).lower() == "https") or url.lower().startswith("https://"),
        "content_length": _as_int(
            row.get("content_length") or row.get("content-length") or headers.get("content-length")
        ),
        "content_type": (
            row.get("content_type")
            or row.get("content-type")
            or headers.get("content-type")
            or headers.get("Content-Type")
        ),
        "server": row.get("webserver") or headers.get("server") or headers.get("Server"),
        "favicon_hash": str(row.get("favicon") or row.get("favicon_hash") or "") or None,
        "url": url or None,
        "host": row.get("host") or row.get("input"),
        "ip": _first_ip(row),
        "port": port,
        "scheme": scheme,
        "probe_source": "projectdiscovery_httpx",
    }
    if tls_meta:
        http["tls"] = {
            k: tls_meta.get(k)
            for k in ("host", "version", "cipher", "subject_cn", "issuer_cn")
            if tls_meta.get(k) is not None
        }
    return {"http": http}


def dedupe_httpx_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        if row.get("failed") is True:
            continue
        url = str(row.get("url") or row.get("input") or "").rstrip("/")
        if not url or url in seen:
            continue
        seen.add(url)
        out.append(row)
    return out


def pd_httpx_binary() -> Optional[str]:
    """Return the ProjectDiscovery httpx binary, skipping the Python CLI wrapper."""
    for name in ("pd-httpx", "httpx"):
        path = which(name)
        if not path:
            continue
        try:
            with open(path, "rb") as fh:
                if fh.read(2) == b"#!":
                    continue
        except OSError:
            continue
        return path
    return None


def pick_best_httpx_row(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def score(row: dict[str, Any]) -> tuple[int, int, int]:
        status = _as_int(row.get("status_code") or row.get("status-code")) or 0
        url = str(row.get("url") or "")
        class_bonus = 2 if 200 <= status < 300 else (1 if 300 <= status < 400 else 0)
        https_bonus = 1 if url.lower().startswith("https://") else 0
        return (class_bonus, status, https_bonus)

    return max(rows, key=score)


class HttpxPlugin(InfraPlugin):
    name = "httpx"
    version = "1.1.0"
    requires_binary = "httpx"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    def _candidate_urls(self, context: PluginContext) -> list[str]:
        host = (context.hostname or "").strip()
        if not host:
            return []
        # Prefer HTTP/HTTPS-confirmed ports (post-Nmap). Fall back to open ports,
        # then to the classic web pair — never probe arbitrary non-web ports first.
        ports = list(context.http_ports) if context.http_ports else []
        if not ports:
            ports = [p for p in (context.open_ports or []) if p in _WEBISH_PORTS]
        if not ports:
            ports = [80, 443]
        urls: list[str] = []
        for port in ports:
            if port in (443, 8443, 9443):
                urls.append(f"https://{host}:{port}" if port != 443 else f"https://{host}")
            elif port in (80, 8080, 8000, 8008, 8888):
                urls.append(f"http://{host}:{port}" if port != 80 else f"http://{host}")
            else:
                urls.append(f"https://{host}:{port}")
                urls.append(f"http://{host}:{port}")
        seen: set[str] = set()
        out: list[str] = []
        for url in urls:
            if url not in seen:
                seen.add(url)
                out.append(url)
        return out[:12]

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        urls = self._candidate_urls(context)
        if not urls:
            result.skipped = True
            result.skipped_reason = "no HTTP candidate URLs"
            result.mark_done()
            return result

        binary = pd_httpx_binary()
        if binary:
            try:
                normalized = await self._binary_probe(binary, urls)
                if normalized:
                    result.normalized = normalized
                    result.mark_done()
                    return result
            except Exception:  # noqa: BLE001 — isolate binary failures
                pass

        try:
            normalized = await self._python_probe(urls)
            if normalized:
                result.normalized = normalized
                result.error = None
            else:
                result.skipped = True
                result.skipped_reason = "no HTTP responses"
        except Exception as exc:  # noqa: BLE001
            result.error = str(exc)[:300]
        result.mark_done()
        return result

    async def _binary_probe(self, binary: str, urls: list[str]) -> Optional[dict[str, Any]]:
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
            "-include-chain",
            "-disable-update-check",
            "-timeout",
            str(int(self._settings.http_timeout_seconds)),
        ]
        code, out, _err = await run_cmd(
            args,
            timeout=self._settings.plugin_timeout_seconds,
            input_text="\n".join(urls),
            retries=0,
        )
        rows = dedupe_httpx_rows(parse_json_lines(out))
        if rows:
            return normalize_httpx_row(pick_best_httpx_row(rows))
        # timeout / crash / empty JSON → caller falls back to Python
        if code == 124 or code not in (0, 1) or not out.strip():
            return None
        return None

    async def _python_probe(self, urls: list[str]) -> Optional[dict[str, Any]]:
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
                match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
                if match:
                    title = " ".join(match.group(1).split())[:200]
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
                parsed = httpx.URL(str(resp.url))
                return {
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
                        "content_length": int(
                            resp.headers.get("content-length") or len(resp.content)
                        ),
                        "content_type": resp.headers.get("content-type"),
                        "server": server,
                        "favicon_hash": favicon_hash,
                        "url": str(resp.url),
                        "host": parsed.host,
                        "ip": None,
                        "port": parsed.port
                        or (443 if str(resp.url).startswith("https") else 80),
                        "scheme": parsed.scheme,
                        "probe_source": "python_httpx",
                    }
                }
        return None
