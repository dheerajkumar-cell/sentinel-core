"""gowitness — HTTP(S) screenshot capture for pipeline-authorized URLs."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import run_cmd, which

_HTTP_SCHEMES = {"http", "https"}
_IMAGE_SUFFIXES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}


def authorized_gowitness_url(context: PluginContext) -> Optional[str]:
    """HTTP(S) URL already discovered by httpx for this asset. Never invents a URL."""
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
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            return None
    return url


def normalize_screenshot_url(url: str) -> str:
    parsed = urlparse(str(url).strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    if path.endswith("/"):
        path = path[:-1]
    netloc = host
    port = parsed.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}{path}"


def chrome_binary() -> Optional[str]:
    for name in (
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
    ):
        found = which(name)
        if found:
            return found
    return None


def screenshot_reference(path: Path, screenshot_root: Path) -> str:
    """Filesystem reference relative to ID_SCREENSHOT_DIR (never image bytes)."""
    try:
        return str(path.resolve().relative_to(screenshot_root.resolve()))
    except (ValueError, OSError):
        return str(path)


def _content_type_for(path: Path) -> str:
    return _IMAGE_SUFFIXES.get(path.suffix.lower(), "application/octet-stream")


def collect_screenshot_files(out_dir: Path) -> list[Path]:
    if not out_dir.is_dir():
        return []
    files: list[Path] = []
    for root, _dirs, names in os.walk(out_dir):
        for name in names:
            suffix = Path(name).suffix.lower()
            if suffix in _IMAGE_SUFFIXES:
                files.append(Path(root) / name)
    files.sort()
    return files


def build_screenshot_record(
    *,
    url: str,
    hostname: str,
    path: Optional[str],
    status: str,
    screenshot_root: Optional[Path] = None,
    captured_at: Optional[datetime] = None,
) -> dict[str, Any]:
    ref = path
    content_type = None
    if path:
        p = Path(path)
        content_type = _content_type_for(p)
        if screenshot_root is not None:
            ref = screenshot_reference(p, screenshot_root)
    return {
        "url": url,
        "hostname": hostname,
        "path": ref,
        "content_type": content_type,
        "captured_at": (captured_at or datetime.now(timezone.utc)).isoformat(),
        "status": status,
    }


def parse_gowitness_jsonl(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


class GowitnessPlugin(InfraPlugin):
    name = "gowitness"
    version = "3.1.1"
    requires_binary = "gowitness"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        url = authorized_gowitness_url(context)
        hostname = context.hostname or ""
        root = Path(self._settings.screenshot_dir)

        if not url:
            result.skipped = True
            result.skipped_reason = "no authorized http(s) url from httpx"
            result.normalized = {"screenshots": []}
            result.mark_done()
            return result

        seen = context.settings.get("screenshot_seen")
        key = normalize_screenshot_url(url)
        if isinstance(seen, set):
            if key in seen:
                result.skipped = True
                result.skipped_reason = "duplicate url in this scan"
                result.normalized = {
                    "screenshots": [
                        build_screenshot_record(
                            url=url,
                            hostname=hostname,
                            path=None,
                            status="skipped",
                        )
                    ]
                }
                result.mark_done()
                return result
            seen.add(key)

        binary = which("gowitness")
        if not binary:
            result.skipped = True
            result.skipped_reason = "gowitness binary not found"
            result.normalized = {"screenshots": []}
            result.mark_done()
            return result

        safe_host = (hostname or "unknown").replace("/", "_").replace("..", "_")
        out_dir = root / safe_host
        out_dir.mkdir(parents=True, exist_ok=True)
        before = {p.resolve() for p in collect_screenshot_files(out_dir)}

        page_timeout = max(1, int(getattr(self._settings, "gowitness_timeout_seconds", 15) or 15))
        delay = max(0, int(getattr(self._settings, "gowitness_delay_seconds", 1) or 0))
        threads = max(1, int(getattr(self._settings, "gowitness_threads", 1) or 1))
        fmt = str(getattr(self._settings, "gowitness_format", "jpeg") or "jpeg").lower()
        if fmt not in {"jpeg", "png"}:
            fmt = "jpeg"
        quality = int(getattr(self._settings, "gowitness_jpeg_quality", 60) or 60)
        quality = min(100, max(1, quality))
        win_x = max(320, int(getattr(self._settings, "gowitness_window_x", 1280) or 1280))
        win_y = max(240, int(getattr(self._settings, "gowitness_window_y", 720) or 720))
        cmd_timeout = float(page_timeout + delay + 20)

        args = [
            binary,
            "scan",
            "single",
            "-u",
            url,
            "-s",
            str(out_dir),
            "-T",
            str(page_timeout),
            "-t",
            str(threads),
            "--delay",
            str(delay),
            "--screenshot-format",
            fmt,
            "--screenshot-jpeg-quality",
            str(quality),
            "--chrome-window-x",
            str(win_x),
            "--chrome-window-y",
            str(win_y),
            "--uri-filter",
            "http",
            "--uri-filter",
            "https",
            "--write-none",
            "--quiet",
        ]
        chrome = chrome_binary()
        if chrome:
            args.extend(["--chrome-path", chrome])

        code, _out, err = await run_cmd(args, timeout=cmd_timeout)

        if code == 124:
            result.error = "timeout"
            result.normalized = {
                "screenshots": [
                    build_screenshot_record(
                        url=url, hostname=hostname, path=None, status="timeout"
                    )
                ]
            }
            result.mark_done()
            return result

        new_files = [
            p for p in collect_screenshot_files(out_dir) if p.resolve() not in before
        ]
        shots: list[dict[str, Any]] = []
        for path in new_files:
            shots.append(
                build_screenshot_record(
                    url=url,
                    hostname=hostname,
                    path=str(path),
                    status="captured",
                    screenshot_root=root,
                )
            )

        if not shots:
            status = "failed"
            if code not in (0, 1):
                result.error = (err or "")[:300] or f"gowitness exit {code}"
            shots = [
                build_screenshot_record(
                    url=url, hostname=hostname, path=None, status=status
                )
            ]

        result.normalized = {"screenshots": shots}
        result.mark_done()
        return result
