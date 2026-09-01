"""Resolve gowitness screenshot files that belong to a stored job result."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def listed_screenshot_paths(result: dict[str, Any] | None) -> set[str]:
    paths: set[str] = set()
    for asset in (result or {}).get("assets") or []:
        if not isinstance(asset, dict):
            continue
        for shot in asset.get("screenshots") or []:
            if not isinstance(shot, dict):
                continue
            raw = str(shot.get("path") or "").replace("\\", "/").lstrip("/")
            if raw:
                paths.add(raw)
    return paths


def resolve_screenshot_file(
    screenshot_root: Path,
    result: dict[str, Any] | None,
    requested: str,
) -> Path | None:
    rel = requested.replace("\\", "/").lstrip("/")
    if not rel or ".." in Path(rel).parts:
        return None
    if rel not in listed_screenshot_paths(result):
        return None
    root = screenshot_root.resolve()
    full = (root / rel).resolve()
    if not full.is_file() or not full.is_relative_to(root):
        return None
    return full
