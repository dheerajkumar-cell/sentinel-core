"""Shared helpers for discovery plugins."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
from dataclasses import dataclass, field
from typing import Any, Optional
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


def unique_sorted(values: list[str]) -> list[str]:
    return sorted({v for v in values if v})


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [p.strip() for p in value.split(",") if p.strip()]
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            if isinstance(item, str):
                text = item.strip()
                if text:
                    out.append(text)
            else:
                out.extend(_as_str_list(item))
        return out
    text = str(value).strip()
    return [text] if text else []


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@dataclass
class DnsxHostResult:
    host: str
    ips: list[str] = field(default_factory=list)
    records: dict[str, list[str]] = field(default_factory=dict)
    ttl: Optional[int] = None
    dnssec: Optional[bool] = None


def parse_dnsx_text_line(line: str) -> Optional[tuple[str, list[str]]]:
    """Parse dnsx `-resp` text: `www.example.com [A] [93.184.216.34]`."""
    raw = (line or "").strip()
    if not raw:
        return None
    host = clean_hostname(raw.split()[0])
    if not host:
        return None
    ips: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"\[([^\]]+)\]", raw):
        candidate = match.group(1).strip()
        if not _is_ip(candidate) or candidate in seen:
            continue
        seen.add(candidate)
        ips.append(candidate)
    return host, ips


def parse_dnsx_json_line(line: str) -> Optional[DnsxHostResult]:
    raw = (line or "").strip()
    if not raw.startswith("{"):
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    host = clean_hostname(str(data.get("host") or ""))
    if not host:
        return None
    mapping = (
        ("a", "A"),
        ("aaaa", "AAAA"),
        ("cname", "CNAME"),
        ("ns", "NS"),
        ("mx", "MX"),
        ("txt", "TXT"),
    )
    records: dict[str, list[str]] = {}
    for key, rtype in mapping:
        values = unique_sorted(_as_str_list(data.get(key)))
        if values:
            records[rtype] = values
    ips = unique_sorted([*records.get("A", []), *records.get("AAAA", [])])
    ttl_raw = data.get("ttl")
    ttl: Optional[int] = None
    if ttl_raw is not None:
        try:
            ttl = int(ttl_raw)
        except (TypeError, ValueError):
            ttl = None
    dnssec = True if data.get("dnskey") else None
    return DnsxHostResult(host=host, ips=ips, records=records, ttl=ttl, dnssec=dnssec)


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
