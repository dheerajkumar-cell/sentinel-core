"""Shared helpers for web enum plugins."""

from __future__ import annotations

import asyncio
import re
import shutil
from typing import Iterable, Optional
from urllib.parse import urlparse

from app.domain.schemas.web_enum import ApiEndpoint, LiveUrl

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_API_PATH_RE = re.compile(
    r"(?:/api(?:/|$)|/graphql|/rest(?:/|$)|/v[123](?:/|$)|/swagger|/openapi|/actuator)",
    re.IGNORECASE,
)
_SPEC_MARKERS = ("swagger", "openapi", "api-docs")
_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"}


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


def preferred_bases(live_urls: Iterable[LiveUrl]) -> dict[str, str]:
    bases: dict[str, str] = {}
    for item in live_urls:
        if item.host not in bases or item.url.startswith("https://"):
            bases[item.host] = item.url.rstrip("/")
    return bases


def in_scope_url(url: str, allowed_hosts: set[str]) -> bool:
    host = normalize_host(url)
    return host is not None and host in allowed_hosts


def looks_like_api(url: str) -> bool:
    path = urlparse(url).path or "/"
    if _API_PATH_RE.search(path):
        return True
    if path.lower().endswith(".json"):
        return True
    return False


def looks_like_spec(url: str) -> bool:
    path = (urlparse(url).path or "").lower()
    return any(marker in path for marker in _SPEC_MARKERS)


def join_base_path(base: str, path: str) -> str:
    path_norm = path if path.startswith("/") else f"/{path}"
    return base.rstrip("/") + path_norm


def normalize_method(value: Optional[str]) -> str:
    method = (value or "GET").strip().upper()
    return method if method in _HTTP_METHODS else "GET"


def dedupe_endpoints(endpoints: Iterable[ApiEndpoint]) -> list[ApiEndpoint]:
    seen: set[tuple[str, str]] = set()
    out: list[ApiEndpoint] = []
    for item in endpoints:
        key = (item.method.upper(), item.url)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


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
