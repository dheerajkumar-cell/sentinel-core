"""Live HTTP probe (Python httpx) + optional ProjectDiscovery httpx binary."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Optional

import httpx
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from app.core.config import Settings
from app.domain.schemas.web_enum import LiveUrl, PluginDiagnostic
from app.infrastructure.plugins.helpers import (
    base_urls_for_host,
    binary_available,
    run_command,
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _extract_title(html: str) -> Optional[str]:
    m = _TITLE_RE.search(html or "")
    if not m:
        return None
    title = re.sub(r"\s+", " ", m.group(1)).strip()[:200] or None
    if title:
        # Drop control chars that break JSON consumers
        title = "".join(ch for ch in title if ch >= " " or ch in "\t")
    return title or None


async def probe_hosts_python(
    hosts: list[str],
    settings: Settings,
) -> tuple[list[LiveUrl], PluginDiagnostic]:
    sem = asyncio.Semaphore(settings.probe_concurrency)
    live: list[LiveUrl] = []
    t0 = asyncio.get_event_loop().time()

    async with httpx.AsyncClient(
        timeout=settings.http_timeout_seconds,
        follow_redirects=settings.follow_redirects,
        verify=False,
    ) as client:

        async def _one(url: str, host: str) -> Optional[LiveUrl]:
            async with sem:
                try:
                    res = await client.get(url)
                    title = None
                    ctype = res.headers.get("content-type")
                    if ctype and "html" in ctype.lower():
                        title = _extract_title(res.text[:50_000])
                    tech: list[str] = []
                    server = res.headers.get("server")
                    if server:
                        tech.append(server)
                    powered = res.headers.get("x-powered-by")
                    if powered:
                        tech.append(powered)
                    return LiveUrl(
                        url=url,
                        host=host,
                        status_code=res.status_code,
                        title=title,
                        content_length=len(res.content) if res.content is not None else None,
                        content_type=ctype,
                        tech=tech,
                        final_url=str(res.url),
                        source="http_probe",
                    )
                except Exception:
                    return None

        tasks = []
        for host in hosts:
            for url in base_urls_for_host(host):
                tasks.append(_one(url, host))
        results = await asyncio.gather(*tasks)
        live = [r for r in results if r is not None]

    # Prefer https when both work for same host
    by_host: dict[str, list[LiveUrl]] = {}
    for item in live:
        by_host.setdefault(item.host, []).append(item)
    preferred: list[LiveUrl] = []
    for host, items in by_host.items():
        https = [i for i in items if i.url.startswith("https://")]
        preferred.extend(https if https else items)

    ms = (asyncio.get_event_loop().time() - t0) * 1000
    diag = PluginDiagnostic(
        plugin="http_probe",
        status="ok",
        execution_time_ms=ms,
        items_found=len(preferred),
    )
    return preferred, diag


async def probe_hosts_httpx_binary(
    hosts: list[str],
    settings: Settings,
) -> tuple[list[LiveUrl], PluginDiagnostic]:
    if not settings.binary_plugins_enabled or not binary_available("httpx"):
        return [], PluginDiagnostic(
            plugin="httpx",
            status="skipped",
            skipped_reason="binary_unavailable:httpx",
        )

    t0 = asyncio.get_event_loop().time()
    code, out, err = await run_command(
        [
            "httpx",
            "-silent",
            "-json",
            "-title",
            "-tech-detect",
            "-status-code",
            "-content-length",
            "-follow-redirects",
        ],
        timeout=max(60.0, settings.http_timeout_seconds * len(hosts)),
        input_text="\n".join(hosts),
    )
    ms = (asyncio.get_event_loop().time() - t0) * 1000
    if code != 0:
        return [], PluginDiagnostic(
            plugin="httpx",
            status="failed",
            execution_time_ms=ms,
            error=(err or out or f"exit_{code}")[:500],
        )

    live: list[LiveUrl] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = row.get("url") or row.get("input") or ""
        host = row.get("host") or ""
        if not host and url:
            from urllib.parse import urlparse

            host = urlparse(url).hostname or ""
        if not url or not host:
            continue
        tech = row.get("tech") or row.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        live.append(
            LiveUrl(
                url=url,
                host=host,
                status_code=row.get("status_code") or row.get("status-code"),
                title=row.get("title"),
                content_length=row.get("content_length") or row.get("content-length"),
                content_type=row.get("content_type"),
                tech=list(tech) if isinstance(tech, list) else [],
                final_url=row.get("final_url") or url,
                source="httpx",
            )
        )

    return live, PluginDiagnostic(
        plugin="httpx",
        status="ok",
        execution_time_ms=ms,
        items_found=len(live),
    )
