"""Shared helpers for discovery plugins."""

from __future__ import annotations

import asyncio
import re
import shutil
from typing import Optional
from urllib.parse import urlparse

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9*-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$",
    re.IGNORECASE,
)


def root_domain(hostname: str) -> Optional[str]:
    host = hostname.strip(".").lower()
    if not host or " " in host:
        return None
    parts = host.split(".")
    if len(parts) < 2:
        return host
    # naive eTLD+1 (good enough for discovery normalization)
    return ".".join(parts[-2:])


def clean_hostname(value: str) -> Optional[str]:
    raw = (value or "").strip().lower()
    if not raw:
        return None
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    raw = raw.strip(".").split("/")[0].split(":")[0]
    if raw.startswith("*."):
        raw = raw[2:]
    if not raw or not _HOST_RE.match(raw.replace("*", "a")):
        return None
    return raw


def binary_available(name: str) -> bool:
    return shutil.which(name) is not None


async def run_command(
    args: list[str],
    *,
    timeout: float = 60.0,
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
