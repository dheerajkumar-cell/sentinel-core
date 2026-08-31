"""Katana crawl — discover API-looking endpoints from live HTTP hosts."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Optional
from urllib.parse import urlparse

from app.core.config import Settings
from app.domain.schemas.web_enum import ApiEndpoint, LiveUrl, PluginDiagnostic
from app.infrastructure.plugins.helpers import (
    binary_available,
    in_scope_url,
    looks_like_api,
    looks_like_spec,
    normalize_host,
    normalize_method,
    preferred_bases,
    run_command,
)


def parse_katana_line(line: str) -> Optional[dict[str, Any]]:
    raw = (line or "").strip()
    if not raw:
        return None
    if raw.startswith("{") and raw.endswith("}"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
        request = data.get("request") if isinstance(data.get("request"), dict) else {}
        response = data.get("response") if isinstance(data.get("response"), dict) else {}
        url = (
            request.get("endpoint")
            or request.get("url")
            or data.get("url")
            or data.get("endpoint")
        )
        if not url:
            return None
        status = response.get("status_code") or data.get("status_code") or data.get("status")
        return {
            "url": str(url),
            "method": normalize_method(request.get("method") or data.get("method")),
            "status_code": int(status) if status is not None else None,
            "content_type": response.get("headers", {}).get("content-type")
            if isinstance(response.get("headers"), dict)
            else None,
        }
    if raw.startswith("http://") or raw.startswith("https://"):
        return {"url": raw.split()[0], "method": "GET", "status_code": None}
    return None


def endpoint_from_katana(
    row: dict[str, Any],
    allowed_hosts: set[str],
) -> Optional[ApiEndpoint]:
    url = str(row.get("url") or "")
    if not url or not in_scope_url(url, allowed_hosts):
        return None
    if not looks_like_api(url) and not looks_like_spec(url):
        return None
    host = normalize_host(url)
    if not host:
        return None
    path = urlparse(url).path or "/"
    return ApiEndpoint(
        url=url,
        host=host,
        path=path,
        method=normalize_method(row.get("method")),
        status_code=row.get("status_code"),
        content_type=row.get("content_type"),
        source="katana",
    )


async def discover_katana(
    live_urls: list[LiveUrl],
    settings: Settings,
) -> tuple[list[ApiEndpoint], PluginDiagnostic, list[str]]:
    if not settings.binary_plugins_enabled or not binary_available("katana"):
        return [], PluginDiagnostic(
            plugin="katana",
            status="skipped",
            skipped_reason="binary_unavailable:katana",
        ), []
    if not live_urls:
        return [], PluginDiagnostic(
            plugin="katana",
            status="skipped",
            skipped_reason="no_live_urls",
        ), []

    allowed = {item.host for item in live_urls}
    bases = preferred_bases(live_urls)
    found: list[ApiEndpoint] = []
    spec_urls: list[str] = []
    errors: list[str] = []
    t0 = asyncio.get_event_loop().time()
    timeout = max(15.0, float(settings.katana_timeout))
    req_timeout = max(3, min(10, int(settings.http_timeout_seconds)))

    for host, base in bases.items():
        host_count = 0
        code, out, err = await run_command(
            [
                "katana",
                "-u",
                base,
                "-silent",
                "-jsonl",
                "-d",
                str(max(1, settings.katana_depth)),
                "-jc",
                "-kf",
                "robotstxt,sitemapxml",
                "-fs",
                "fqdn",
                "-or",
                "-ob",
                "-timeout",
                str(req_timeout),
                "-ct",
                f"{int(timeout)}s",
                "-c",
                str(max(1, settings.katana_concurrency)),
                "-disable-update-check",
            ],
            timeout=timeout + 15.0,
        )
        if code not in (0,):
            errors.append((err or out or f"exit_{code}")[:200])
            continue
        for line in out.splitlines():
            row = parse_katana_line(line)
            if not row:
                continue
            url = str(row.get("url") or "")
            if looks_like_spec(url) and in_scope_url(url, allowed):
                spec_urls.append(url)
            endpoint = endpoint_from_katana(row, allowed)
            if not endpoint:
                continue
            found.append(endpoint)
            host_count += 1
            if host_count >= settings.katana_max_endpoints:
                break

    ms = (asyncio.get_event_loop().time() - t0) * 1000
    if found:
        return found, PluginDiagnostic(
            plugin="katana",
            status="ok",
            execution_time_ms=ms,
            items_found=len(found),
        ), spec_urls
    if errors:
        return [], PluginDiagnostic(
            plugin="katana",
            status="failed",
            execution_time_ms=ms,
            error="; ".join(errors)[:500],
        ), spec_urls
    return [], PluginDiagnostic(
        plugin="katana",
        status="ok",
        execution_time_ms=ms,
        items_found=0,
    ), spec_urls
