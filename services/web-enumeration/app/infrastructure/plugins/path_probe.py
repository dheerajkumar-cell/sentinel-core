"""Path / content discovery — Python wordlist probe + optional ffuf."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin

import httpx
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from app.core.config import Settings
from app.domain.schemas.web_enum import LiveUrl, PluginDiagnostic, WebPath
from app.infrastructure.plugins.helpers import binary_available, run_command


def _load_wordlist(path: str, limit: int) -> list[str]:
    p = Path(path)
    if not p.is_file():
        return []
    words: list[str] = []
    for line in p.read_text().splitlines():
        w = line.strip()
        if not w or w.startswith("#"):
            continue
        words.append(w.lstrip("/"))
        if len(words) >= limit:
            break
    return words


async def discover_paths_python(
    live_urls: list[LiveUrl],
    settings: Settings,
) -> tuple[list[WebPath], PluginDiagnostic]:
    words = _load_wordlist(settings.wordlist_path, settings.max_paths_per_host)
    if not words:
        return [], PluginDiagnostic(
            plugin="path_probe",
            status="skipped",
            skipped_reason="wordlist_missing",
        )
    if not live_urls:
        return [], PluginDiagnostic(
            plugin="path_probe",
            status="skipped",
            skipped_reason="no_live_urls",
        )

    sem = asyncio.Semaphore(settings.probe_concurrency)
    found: list[WebPath] = []
    t0 = asyncio.get_event_loop().time()

    # One preferred base URL per host
    bases: dict[str, str] = {}
    for item in live_urls:
        if item.host not in bases or item.url.startswith("https://"):
            bases[item.host] = item.url.rstrip("/") + "/"

    async with httpx.AsyncClient(
        timeout=settings.http_timeout_seconds,
        follow_redirects=False,
        verify=False,
    ) as client:

        async def _check(host: str, base: str, path: str) -> Optional[WebPath]:
            url = urljoin(base, path)
            async with sem:
                try:
                    res = await client.get(url)
                    # Interesting responses only
                    if res.status_code in {404, 400}:
                        return None
                    if res.status_code >= 500:
                        return None
                    return WebPath(
                        url=url,
                        host=host,
                        path="/" + path.lstrip("/"),
                        status_code=res.status_code,
                        content_length=len(res.content) if res.content is not None else None,
                        content_type=res.headers.get("content-type"),
                        source="path_probe",
                    )
                except Exception:
                    return None

        tasks = []
        for host, base in bases.items():
            for path in words:
                tasks.append(_check(host, base, path))
        results = await asyncio.gather(*tasks)
        found = [r for r in results if r is not None]

    ms = (asyncio.get_event_loop().time() - t0) * 1000
    return found, PluginDiagnostic(
        plugin="path_probe",
        status="ok",
        execution_time_ms=ms,
        items_found=len(found),
    )


async def discover_paths_ffuf(
    live_urls: list[LiveUrl],
    settings: Settings,
) -> tuple[list[WebPath], PluginDiagnostic]:
    if not settings.binary_plugins_enabled or not binary_available("ffuf"):
        return [], PluginDiagnostic(
            plugin="ffuf",
            status="skipped",
            skipped_reason="binary_unavailable:ffuf",
        )

    wordlist = Path(settings.wordlist_path)
    if not wordlist.is_file():
        return [], PluginDiagnostic(
            plugin="ffuf",
            status="skipped",
            skipped_reason="wordlist_missing",
        )
    if not live_urls:
        return [], PluginDiagnostic(
            plugin="ffuf",
            status="skipped",
            skipped_reason="no_live_urls",
        )

    bases: dict[str, str] = {}
    for item in live_urls:
        if item.host not in bases or item.url.startswith("https://"):
            bases[item.host] = item.url.rstrip("/")

    found: list[WebPath] = []
    t0 = asyncio.get_event_loop().time()
    errors: list[str] = []

    for host, base in bases.items():
        code, out, err = await run_command(
            [
                "ffuf",
                "-u",
                f"{base}/FUZZ",
                "-w",
                str(wordlist),
                "-mc",
                "200,201,202,204,301,302,307,401,403",
                "-rate",
                str(settings.ffuf_rate),
                "-t",
                str(min(40, settings.probe_concurrency)),
                "-of",
                "json",
                "-o",
                "/dev/stdout",
                "-s",
            ],
            timeout=300.0,
        )
        if code not in (0,):
            errors.append((err or out or f"exit_{code}")[:200])
            continue
        try:
            # ffuf may print noise; find JSON object
            data = json.loads(out) if out.strip().startswith("{") else {}
            if not data:
                for line in reversed(out.splitlines()):
                    if line.strip().startswith("{"):
                        data = json.loads(line)
                        break
            results = data.get("results") or []
            for row in results:
                url = row.get("url") or ""
                path = row.get("input", {}).get("FUZZ") if isinstance(row.get("input"), dict) else ""
                found.append(
                    WebPath(
                        url=url,
                        host=host,
                        path="/" + str(path).lstrip("/") if path else url,
                        status_code=row.get("status"),
                        content_length=row.get("length"),
                        content_type=row.get("content-type"),
                        source="ffuf",
                    )
                )
        except Exception as exc:
            errors.append(str(exc)[:200])

    ms = (asyncio.get_event_loop().time() - t0) * 1000
    if found:
        return found, PluginDiagnostic(
            plugin="ffuf",
            status="ok",
            execution_time_ms=ms,
            items_found=len(found),
        )
    if errors:
        return [], PluginDiagnostic(
            plugin="ffuf",
            status="failed",
            execution_time_ms=ms,
            error="; ".join(errors)[:500],
        )
    return [], PluginDiagnostic(
        plugin="ffuf",
        status="ok",
        execution_time_ms=ms,
        items_found=0,
    )
