"""OpenAPI / Swagger spec fetch and parse (no extra binary)."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx
import urllib3
import yaml

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from app.core.config import Settings
from app.domain.schemas.web_enum import ApiEndpoint, LiveUrl, PluginDiagnostic
from app.infrastructure.plugins.helpers import (
    in_scope_url,
    join_base_path,
    looks_like_spec,
    normalize_host,
    normalize_method,
    preferred_bases,
)

_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def load_spec_body(text: str, content_type: str = "", url: str = "") -> Any:
    ct = (content_type or "").lower()
    lowered = url.lower()
    prefer_yaml = "yaml" in ct or lowered.endswith((".yaml", ".yml"))
    if prefer_yaml:
        return yaml.safe_load(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return yaml.safe_load(text)


def is_openapi_document(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if not isinstance(data.get("paths"), dict):
        return False
    return bool(data.get("openapi") or data.get("swagger"))


def parse_openapi_document(
    data: dict[str, Any],
    spec_url: str,
    allowed_hosts: set[str],
) -> list[ApiEndpoint]:
    spec_host = normalize_host(spec_url)
    if spec_host and spec_host not in allowed_hosts:
        return []
    if not is_openapi_document(data):
        return []

    parsed = urlparse(spec_url)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
    bases = _spec_bases(data, spec_url, origin)
    in_scope = [b for b in bases if in_scope_url(b, allowed_hosts)]
    if not in_scope and origin and in_scope_url(origin, allowed_hosts):
        in_scope = [origin]
    if not in_scope:
        return []

    endpoints: list[ApiEndpoint] = []
    for path, ops in (data.get("paths") or {}).items():
        if not isinstance(path, str) or not isinstance(ops, dict):
            continue
        path_norm = path if path.startswith("/") else f"/{path}"
        for method, op in ops.items():
            if str(method).lower() not in _HTTP_METHODS:
                continue
            operation_id = None
            if isinstance(op, dict):
                raw_id = op.get("operationId")
                operation_id = str(raw_id) if raw_id else None
            for base in in_scope:
                url = join_base_path(base, path_norm)
                host = normalize_host(url)
                if not host or host not in allowed_hosts:
                    continue
                endpoints.append(
                    ApiEndpoint(
                        url=url,
                        host=host,
                        path=path_norm,
                        method=normalize_method(str(method)),
                        source="openapi",
                        spec_url=spec_url,
                        operation_id=operation_id,
                        content_type="application/json",
                    )
                )
    return endpoints


def _spec_bases(data: dict[str, Any], spec_url: str, origin: str) -> list[str]:
    parsed = urlparse(spec_url)
    swagger = str(data.get("swagger") or "")
    if swagger.startswith("2"):
        schemes = data.get("schemes") or ([parsed.scheme] if parsed.scheme else ["https"])
        host = data.get("host") or parsed.netloc
        base_path = data.get("basePath") or ""
        return [
            f"{scheme}://{host}{base_path}".rstrip("/")
            for scheme in schemes
            if scheme and host
        ]

    bases: list[str] = []
    for server in data.get("servers") or []:
        raw = server.get("url") if isinstance(server, dict) else None
        if not raw or not isinstance(raw, str):
            continue
        if raw.startswith("/"):
            url = f"{origin}{raw}" if origin else raw
        elif raw.startswith("http://") or raw.startswith("https://"):
            url = raw
        else:
            url = urljoin(spec_url, raw)
        bases.append(url.rstrip("/"))
    if not bases and origin:
        bases.append(origin)
    return bases


async def discover_openapi(
    live_urls: list[LiveUrl],
    settings: Settings,
    extra_spec_urls: Optional[list[str]] = None,
    *,
    probe_well_known: bool = True,
) -> tuple[list[ApiEndpoint], PluginDiagnostic, list[str]]:
    if not settings.openapi_enabled:
        return [], PluginDiagnostic(
            plugin="openapi",
            status="skipped",
            skipped_reason="disabled",
        ), []
    if not live_urls:
        return [], PluginDiagnostic(
            plugin="openapi",
            status="skipped",
            skipped_reason="no_live_urls",
        ), []

    allowed = {item.host for item in live_urls}
    bases = preferred_bases(live_urls)
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(url: str) -> None:
        cleaned = url.strip()
        if not cleaned or cleaned in seen:
            return
        if not in_scope_url(cleaned, allowed):
            return
        seen.add(cleaned)
        candidates.append(cleaned)

    if probe_well_known:
        for base in bases.values():
            for path in settings.openapi_path_list:
                _add(join_base_path(base, path))
    for extra in extra_spec_urls or []:
        if looks_like_spec(extra):
            _add(extra)

    if not candidates:
        return [], PluginDiagnostic(
            plugin="openapi",
            status="skipped",
            skipped_reason="no_spec_candidates",
        ), []

    t0 = asyncio.get_event_loop().time()
    endpoints: list[ApiEndpoint] = []
    spec_urls: list[str] = []
    errors: list[str] = []
    sem = asyncio.Semaphore(settings.probe_concurrency)

    async with httpx.AsyncClient(
        timeout=settings.http_timeout_seconds,
        follow_redirects=True,
        verify=False,
    ) as client:

        async def _fetch(url: str) -> None:
            async with sem:
                try:
                    res = await client.get(url)
                except Exception as exc:
                    errors.append(f"{url}:{exc}"[:200])
                    return
                if res.status_code >= 400:
                    return
                try:
                    data = load_spec_body(
                        res.text,
                        res.headers.get("content-type", ""),
                        url,
                    )
                except Exception as exc:
                    errors.append(f"{url}:parse:{exc}"[:200])
                    return
                parsed = parse_openapi_document(data, url, allowed)
                if parsed:
                    spec_urls.append(url)
                    endpoints.extend(parsed)

        await asyncio.gather(*[_fetch(url) for url in candidates])

    ms = (asyncio.get_event_loop().time() - t0) * 1000
    if endpoints:
        return endpoints, PluginDiagnostic(
            plugin="openapi",
            status="ok",
            execution_time_ms=ms,
            items_found=len(endpoints),
        ), spec_urls
    if errors and not spec_urls:
        return [], PluginDiagnostic(
            plugin="openapi",
            status="failed",
            execution_time_ms=ms,
            error="; ".join(errors)[:500],
        ), []
    return [], PluginDiagnostic(
        plugin="openapi",
        status="ok",
        execution_time_ms=ms,
        items_found=0,
    ), spec_urls
