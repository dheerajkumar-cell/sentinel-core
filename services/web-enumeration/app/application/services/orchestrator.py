"""Web enumeration orchestrator — live probe, paths, then API discovery."""

from __future__ import annotations

import asyncio
from collections import Counter
from typing import Any, Awaitable, Callable, Optional

from app.core.config import Settings
from app.domain.schemas.web_enum import (
    ApiEndpoint,
    PluginDiagnostic,
    WebEnumerationObject,
)
from app.infrastructure.plugins.helpers import dedupe_endpoints, looks_like_spec, normalize_host
from app.infrastructure.plugins.http_probe import (
    probe_hosts_httpx_binary,
    probe_hosts_python,
)
from app.infrastructure.plugins.katana_plugin import discover_katana
from app.infrastructure.plugins.kiterunner_plugin import discover_kiterunner
from app.infrastructure.plugins.openapi_parser import discover_openapi
from app.infrastructure.plugins.path_probe import (
    discover_paths_ffuf,
    discover_paths_python,
)
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressCb = Callable[[dict[str, Any]], Awaitable[None]]


def _record(
    diag: PluginDiagnostic,
    plugins_run: list[str],
    plugins_skipped: list[str],
    plugins_failed: list[str],
    diagnostics: list[PluginDiagnostic],
) -> None:
    diagnostics.append(diag)
    if diag.status == "ok":
        plugins_run.append(diag.plugin)
    elif diag.status == "skipped":
        plugins_skipped.append(diag.plugin)
    else:
        plugins_failed.append(diag.plugin)


class WebEnumOrchestrator:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def run(
        self,
        *,
        target: str,
        hosts: list[str],
        on_progress: Optional[ProgressCb] = None,
    ) -> WebEnumerationObject:
        async def _emit(event: dict[str, Any]) -> None:
            if on_progress:
                await on_progress(event)

        cleaned: list[str] = []
        seen: set[str] = set()
        for h in hosts:
            n = normalize_host(h)
            if n and n not in seen:
                seen.add(n)
                cleaned.append(n)
            if len(cleaned) >= self._settings.max_hosts_per_scan:
                break

        await _emit({"event": "started", "hosts": len(cleaned)})

        diagnostics: list[PluginDiagnostic] = []
        plugins_run: list[str] = []
        plugins_skipped: list[str] = []
        plugins_failed: list[str] = []

        live, httpx_diag = await probe_hosts_httpx_binary(cleaned, self._settings)
        diagnostics.append(httpx_diag)
        if httpx_diag.status == "ok":
            plugins_run.append("httpx")
        elif httpx_diag.status == "skipped":
            plugins_skipped.append("httpx")
            live, py_diag = await probe_hosts_python(cleaned, self._settings)
            diagnostics.append(py_diag)
            if py_diag.status == "ok":
                plugins_run.append("http_probe")
            else:
                plugins_failed.append("http_probe")
        else:
            plugins_failed.append("httpx")
            live, py_diag = await probe_hosts_python(cleaned, self._settings)
            diagnostics.append(py_diag)
            if py_diag.status == "ok":
                plugins_run.append("http_probe")
            else:
                plugins_failed.append("http_probe")

        await _emit({"event": "live_probe_done", "live": len(live), "progress": 0.45})

        paths, ffuf_diag = await discover_paths_ffuf(live, self._settings)
        diagnostics.append(ffuf_diag)
        if ffuf_diag.status == "ok":
            plugins_run.append("ffuf")
        elif ffuf_diag.status == "skipped":
            plugins_skipped.append("ffuf")
            paths, path_diag = await discover_paths_python(live, self._settings)
            diagnostics.append(path_diag)
            if path_diag.status == "ok":
                plugins_run.append("path_probe")
            elif path_diag.status == "skipped":
                plugins_skipped.append("path_probe")
            else:
                plugins_failed.append("path_probe")
        else:
            plugins_failed.append("ffuf")
            paths, path_diag = await discover_paths_python(live, self._settings)
            diagnostics.append(path_diag)
            if path_diag.status == "ok":
                plugins_run.append("path_probe")
            elif path_diag.status == "skipped":
                plugins_skipped.append("path_probe")
            else:
                plugins_failed.append("path_probe")

        seen_urls: set[str] = set()
        deduped = []
        for p in paths:
            if p.url in seen_urls:
                continue
            seen_urls.add(p.url)
            deduped.append(p)

        await _emit({"event": "path_probe_done", "paths": len(deduped), "progress": 0.65})

        path_specs = [p.url for p in deduped if looks_like_spec(p.url)]
        openapi_eps, openapi_diag, parsed_specs = await discover_openapi(
            live, self._settings, extra_spec_urls=path_specs
        )
        _record(openapi_diag, plugins_run, plugins_skipped, plugins_failed, diagnostics)

        katana_task = discover_katana(live, self._settings)
        kite_task = discover_kiterunner(live, self._settings)
        (katana_eps, katana_diag, katana_specs), (kite_eps, kite_diag) = await asyncio.gather(
            katana_task, kite_task
        )
        _record(katana_diag, plugins_run, plugins_skipped, plugins_failed, diagnostics)
        _record(kite_diag, plugins_run, plugins_skipped, plugins_failed, diagnostics)

        already = set(parsed_specs)
        new_specs = [u for u in katana_specs if u not in already]
        extra_openapi: list[ApiEndpoint] = []
        if new_specs:
            extra_openapi, extra_diag, extra_parsed = await discover_openapi(
                live,
                self._settings,
                extra_spec_urls=new_specs,
                probe_well_known=False,
            )
            already.update(extra_parsed)
            if extra_openapi:
                if extra_diag.status == "ok":
                    openapi_diag.items_found = (openapi_diag.items_found or 0) + extra_diag.items_found
                    if "openapi" not in plugins_run:
                        plugins_run.append("openapi")
                        if "openapi" in plugins_skipped:
                            plugins_skipped.remove("openapi")
                        if "openapi" in plugins_failed:
                            plugins_failed.remove("openapi")

        api_endpoints = dedupe_endpoints(
            [*openapi_eps, *extra_openapi, *katana_eps, *kite_eps]
        )
        by_source = Counter(e.source for e in api_endpoints)
        await _emit(
            {
                "event": "api_discovery_done",
                "api_endpoints": len(api_endpoints),
                "progress": 0.9,
            }
        )

        obj = WebEnumerationObject(
            target=target,
            hosts_input=cleaned,
            live_urls=live,
            paths=deduped,
            api_endpoints=api_endpoints,
            plugins_run=sorted(set(plugins_run)),
            plugins_skipped=sorted(set(plugins_skipped)),
            plugins_failed=sorted(set(plugins_failed)),
            plugin_diagnostics=diagnostics,
            metadata={
                "max_hosts": self._settings.max_hosts_per_scan,
                "wordlist": self._settings.wordlist_path,
                "api_wordlist": self._settings.kiterunner_wordlist_path,
                "katana_depth": self._settings.katana_depth,
                "openapi_specs": sorted(already),
                "api_endpoints_by_source": dict(by_source),
            },
        )
        await _emit({"event": "completed", "progress": 1.0})
        return obj
