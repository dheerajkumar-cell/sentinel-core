"""Shared helpers for binary-backed plugins."""

from __future__ import annotations

import asyncio
import json
import shutil
from typing import Any, Optional


def which(binary: str) -> Optional[str]:
    return shutil.which(binary)


async def run_cmd(
    args: list[str],
    *,
    timeout: float = 120.0,
    input_text: Optional[str] = None,
    retries: int = 0,
    retry_delay_seconds: float = 1.0,
) -> tuple[int, str, str]:
    """Run a subprocess with optional retries on timeout / non-zero exit with empty stdout."""
    attempts = max(0, retries) + 1
    last: tuple[int, str, str] = (1, "", "not started")
    for attempt in range(attempts):
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdin=asyncio.subprocess.PIPE if input_text is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=input_text.encode() if input_text else None),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            last = (124, "", "timeout")
        else:
            last = (
                int(proc.returncode or 0),
                stdout_b.decode("utf-8", errors="replace"),
                stderr_b.decode("utf-8", errors="replace"),
            )
            # Success or useful partial output — stop retrying.
            if last[0] in (0, 1) or last[1].strip():
                return last
        if attempt + 1 < attempts:
            await asyncio.sleep(retry_delay_seconds * (attempt + 1))
    return last


def parse_json_lines(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
        except json.JSONDecodeError:
            continue
    return rows


def parse_json(text: str) -> Any:
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None
