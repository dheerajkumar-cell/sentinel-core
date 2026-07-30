"""Shared helpers for web enum plugins."""

from __future__ import annotations

import asyncio
import re
import shutil
from typing import Optional
from urllib.parse import urlparse

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def binary_available(name: str) -> bool:
    return shutil.which(name) is not None


def normalize_host(value: str) -> Optional[str]:
    raw = (value or "").strip().lower()
    if not raw:
        return None
    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.hostname or ""
    raw = raw.strip(".").split("/")[0].split(":")[0]
    if not raw:
        return None
    if _IP_RE.match(raw) or _HOST_RE.match(raw):
        return raw
    return None


def base_urls_for_host(host: str) -> list[str]:
    return [f"https://{host}", f"http://{host}"]


async def run_command(
    args: list[str],
    *,
    timeout: float = 120.0,
    input_text: Optional[str] = None,
) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if input_text is not None else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input=input_text.encode() if input_text is not None else None),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, "", "timeout"
    return proc.returncode or 0, stdout.decode(errors="ignore"), stderr.decode(errors="ignore")
