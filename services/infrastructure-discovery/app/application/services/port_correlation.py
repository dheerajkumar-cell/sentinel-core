"""Merge port-discovery scanner outputs into one normalized, confidence-scored list.

Step 3 of the Infrastructure Discovery pipeline: correlates Masscan + Naabu
candidate ports into a single deduplicated port list, tracking which
scanner(s) found each port.
"""

from __future__ import annotations

from typing import Any

from app.domain.schemas.infrastructure import PortInfo

# Two independent fast scanners agreeing on an open port is strong evidence.
CONFIDENCE_SINGLE_SOURCE = 0.7
CONFIDENCE_MULTI_SOURCE = 0.99
CONFIDENCE_NMAP_CONFIRMED = 1.0

_SOURCE_LABELS = {
    "masscan": "Masscan",
    "naabu": "Naabu",
    "nmap": "Nmap",
}


def _label(source: str) -> str:
    key = source.strip().lower()
    return _SOURCE_LABELS.get(key, source)


def _rows_by_port(rows: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    for row in rows:
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError):
            continue
        out.setdefault(port, row)
    return out


def merge_port_candidates(
    *,
    masscan_ports: list[dict[str, Any]] | None = None,
    naabu_ports: list[dict[str, Any]] | None = None,
) -> list[PortInfo]:
    """Correlate Masscan + Naabu candidate ports into one normalized list.

    Every returned port tracks `scanner_sources` (which scanner(s) discovered
    it) and a `confidence` score — 0.99 when both scanners agree, 0.7 when
    only one found it. Never exposes raw scanner payloads.
    """
    masscan_by_port = _rows_by_port(masscan_ports or [])
    naabu_by_port = _rows_by_port(naabu_ports or [])

    all_ports = sorted(set(masscan_by_port) | set(naabu_by_port))
    merged: list[PortInfo] = []
    for port in all_ports:
        sources: list[str] = []
        protocol = "tcp"
        if port in masscan_by_port:
            sources.append(_label("masscan"))
            protocol = str(masscan_by_port[port].get("protocol") or protocol)
        if port in naabu_by_port:
            sources.append(_label("naabu"))
            protocol = str(naabu_by_port[port].get("protocol") or protocol)

        confidence = (
            CONFIDENCE_MULTI_SOURCE if len(sources) > 1 else CONFIDENCE_SINGLE_SOURCE
        )
        merged.append(
            PortInfo(
                port=port,
                protocol=protocol,
                state="open",
                scanner_sources=sources,
                confidence=confidence,
            )
        )
    return merged


def apply_nmap_confirmation(
    merged_ports: list[PortInfo], nmap_ports: list[dict[str, Any]]
) -> list[PortInfo]:
    """Enrich correlated ports with Nmap service/version detection.

    Nmap only runs against the already-merged port list, so any port it
    reports on is treated as fully confirmed (confidence 1.0) and gains
    "Nmap" in its scanner_sources.
    """
    by_port = {p.port: p for p in merged_ports}
    for row in nmap_ports:
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError):
            continue
        existing = by_port.get(port)
        sources = list(existing.scanner_sources) if existing else []
        nmap_label = _label("nmap")
        if nmap_label not in sources:
            sources.append(nmap_label)
        by_port[port] = PortInfo(
            port=port,
            protocol=str(row.get("protocol") or (existing.protocol if existing else "tcp")),
            state=row.get("state") or (existing.state if existing else "open"),
            service=row.get("service"),
            version=row.get("version"),
            banner=row.get("banner"),
            tls=row.get("tls"),
            host_script_output=row.get("host_script_output") or [],
            scanner_sources=sources,
            confidence=CONFIDENCE_NMAP_CONFIRMED,
        )
    return list(by_port.values())


_HTTP_SERVICE_NAMES = {
    "http",
    "https",
    "http-proxy",
    "http-alt",
    "ssl/http",
    "ssl/https",
    "https-alt",
}


def http_ports_from_services(ports: list[PortInfo]) -> list[int]:
    """Ports that look like HTTP/HTTPS services (for HTTPX gating)."""
    out: list[int] = []
    for p in ports:
        if p.state != "open":
            continue
        svc = (p.service or "").lower()
        if p.tls or svc in _HTTP_SERVICE_NAMES or "http" in svc:
            out.append(p.port)
            continue
        # Common web ports even if Nmap didn't name the service yet
        if p.port in (80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443):
            out.append(p.port)
    # Preserve order, dedupe
    seen: set[int] = set()
    unique: list[int] = []
    for port in out:
        if port not in seen:
            seen.add(port)
            unique.append(port)
    return unique
