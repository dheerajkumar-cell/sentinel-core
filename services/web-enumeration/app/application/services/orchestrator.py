"""Web enumeration orchestrator — live probe then path discovery."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional

from app.core.config import Settings
from app.domain.schemas.web_enum import PluginDiagnostic, WebEnumerationObject
from app.infrastructure.plugins.helpers import normalize_host
from app.infrastructure.plugins.http_probe import (
    probe_hosts_httpx_binary,
    probe_hosts_python,
)
from app.infrastructure.plugins.path_probe import (
    discover_paths_ffuf,
    discover_paths_python,
)
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

ProgressCb = Callable[[dict[str, Any]], Awaitable[None]]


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

        await _emit({"event": "path_probe_done", "paths": len(paths), "progress": 0.9})

        seen_urls: set[str] = set()
        deduped = []
        for p in paths:
            if p.url in seen_urls:
                continue
            seen_urls.add(p.url)
            deduped.append(p)

        obj = WebEnumerationObject(
            target=target,
            hosts_input=cleaned,
            live_urls=live,
            paths=deduped,
            plugins_run=sorted(set(plugins_run)),
            plugins_skipped=sorted(set(plugins_skipped)),
            plugins_failed=sorted(set(plugins_failed)),
            plugin_diagnostics=diagnostics,
            metadata={
                "max_hosts": self._settings.max_hosts_per_scan,
                "wordlist": self._settings.wordlist_path,
            },
        )
        await _emit({"event": "completed", "progress": 1.0})
        return obj
