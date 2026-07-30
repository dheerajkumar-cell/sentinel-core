"""gowitness — HTTP(S) screenshot capture."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import run_cmd, which


class GowitnessPlugin(InfraPlugin):
    name = "gowitness"
    version = "1.0.0"
    requires_binary = "gowitness"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        binary = which("gowitness")
        if not binary:
            result.skipped = True
            result.skipped_reason = "gowitness binary not found"
            result.mark_done()
            return result

        url = context.settings.get("http_url") or f"https://{context.hostname}"
        out_dir = Path(self._settings.screenshot_dir) / context.hostname.replace("/", "_")
        out_dir.mkdir(parents=True, exist_ok=True)

        args = [
            binary,
            "single",
            url,
            "--screenshot-path",
            str(out_dir),
            "--disable-db",
            "--timeout",
            str(int(self._settings.http_timeout_seconds)),
        ]
        code, _out, err = await run_cmd(args, timeout=self._settings.plugin_timeout_seconds)
        shots: list[dict[str, Any]] = []
        for root, _dirs, files in os.walk(out_dir):
            for name in files:
                if name.lower().endswith((".png", ".jpg", ".jpeg", ".webp")):
                    path = os.path.join(root, name)
                    shots.append(
                        {
                            "url": url,
                            "path": path,
                            "content_type": "image/png" if name.lower().endswith(".png") else "image/jpeg",
                            "captured_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
        if not shots and code != 0:
            result.error = err[:300] or f"gowitness exit {code}"
        result.normalized = {"screenshots": shots}
        result.mark_done()
        return result
