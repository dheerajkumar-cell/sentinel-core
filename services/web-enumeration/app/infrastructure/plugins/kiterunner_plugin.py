"""Kiterunner brute — small API route wordlist against live HTTP hosts."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from app.core.config import Settings
from app.domain.schemas.web_enum import ApiEndpoint, LiveUrl, PluginDiagnostic
from app.infrastructure.plugins.helpers import (
    binary_available,
    in_scope_url,
    normalize_host,
    normalize_method,
    preferred_bases,
    run_command,
)

_TEXT_LINE_RE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|TRACE)\s+"
    r"(\d{3})\s+.*?(https?://\S+)",
    re.IGNORECASE,
)


def parse_kiterunner_json(payload: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if isinstance(payload, list):
        for item in payload:
            rows.extend(parse_kiterunner_json(item))
        return rows
    if isinstance(payload, dict):
        results = payload.get("results") or payload.get("hits")
        if isinstance(results, list):
            for item in results:
                rows.extend(parse_kiterunner_json(item))
            return rows
        url = payload.get("url") or payload.get("target") or payload.get("path")
        if url:
            rows.append(
                {
                    "url": str(url),
                    "method": normalize_method(payload.get("method")),
                    "status_code": payload.get("status") or payload.get("status_code"),
                    "content_type": payload.get("content_type")
                    or payload.get("content-type"),
                }
            )
    return rows


def parse_kiterunner_output(out: str) -> list[dict[str, Any]]:
    text = (out or "").strip()
    if not text:
        return []
    if text.startswith("{") or text.startswith("["):
        try:
            return parse_kiterunner_json(json.loads(text))
        except json.JSONDecodeError:
            pass
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                rows.extend(parse_kiterunner_json(json.loads(stripped)))
                continue
            except json.JSONDecodeError:
                pass
        match = _TEXT_LINE_RE.search(stripped)
        if match:
            rows.append(
                {
                    "method": normalize_method(match.group(1)),
                    "status_code": int(match.group(2)),
                    "url": match.group(3).rstrip("),]"),
                }
            )
    return rows


def endpoint_from_kiterunner(
    row: dict[str, Any],
    host: str,
    base: str,
    allowed_hosts: set[str],
) -> Optional[ApiEndpoint]:
    raw_url = str(row.get("url") or "")
    if raw_url.startswith("/"):
        url = base.rstrip("/") + raw_url
    elif raw_url.startswith("http://") or raw_url.startswith("https://"):
        url = raw_url
    elif raw_url:
        url = base.rstrip("/") + "/" + raw_url.lstrip("/")
    else:
        return None
    if not in_scope_url(url, allowed_hosts):
        return None
    resolved_host = normalize_host(url) or host
    status = row.get("status_code")
    try:
        status_code = int(status) if status is not None else None
    except (TypeError, ValueError):
        status_code = None
    return ApiEndpoint(
        url=url,
        host=resolved_host,
        path=urlparse(url).path or "/",
        method=normalize_method(row.get("method")),
        status_code=status_code,
        content_type=row.get("content_type"),
        source="kiterunner",
    )


async def discover_kiterunner(
    live_urls: list[LiveUrl],
    settings: Settings,
) -> tuple[list[ApiEndpoint], PluginDiagnostic]:
    if not settings.binary_plugins_enabled or not binary_available("kr"):
        return [], PluginDiagnostic(
            plugin="kiterunner",
            status="skipped",
            skipped_reason="binary_unavailable:kr",
        )
    wordlist = Path(settings.kiterunner_wordlist_path)
    if not wordlist.is_file():
        return [], PluginDiagnostic(
            plugin="kiterunner",
            status="skipped",
            skipped_reason="wordlist_missing",
        )
    if not live_urls:
        return [], PluginDiagnostic(
            plugin="kiterunner",
            status="skipped",
            skipped_reason="no_live_urls",
        )

    allowed = {item.host for item in live_urls}
    bases = preferred_bases(live_urls)
    found: list[ApiEndpoint] = []
    errors: list[str] = []
    t0 = asyncio.get_event_loop().time()
    timeout = max(15.0, float(settings.kiterunner_timeout))

    for host, base in bases.items():
        host_count = 0
        code, out, err = await run_command(
            [
                "kr",
                "brute",
                base,
                "-w",
                str(wordlist),
                "-x",
                str(max(1, settings.kiterunner_conns)),
                "-j",
                "1",
                "--fail-status-codes",
                "400,404,500,502",
                "-o",
                "json",
                "-q",
            ],
            timeout=timeout,
        )
        if code not in (0,):
            errors.append((err or out or f"exit_{code}")[:200])
            continue
        for row in parse_kiterunner_output(out):
            endpoint = endpoint_from_kiterunner(row, host, base, allowed)
            if not endpoint:
                continue
            found.append(endpoint)
            host_count += 1
            if host_count >= settings.kiterunner_max_endpoints:
                break

    ms = (asyncio.get_event_loop().time() - t0) * 1000
    if found:
        return found, PluginDiagnostic(
            plugin="kiterunner",
            status="ok",
            execution_time_ms=ms,
            items_found=len(found),
        )
    if errors:
        return [], PluginDiagnostic(
            plugin="kiterunner",
            status="failed",
            execution_time_ms=ms,
            error="; ".join(errors)[:500],
        )
    return [], PluginDiagnostic(
        plugin="kiterunner",
        status="ok",
        execution_time_ms=ms,
        items_found=0,
    )
