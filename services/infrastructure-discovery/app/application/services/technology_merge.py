"""Merge and deduplicate technology fingerprints from multiple scanners."""

from __future__ import annotations

from typing import Any, Iterable, Optional, Sequence, Union

from app.domain.schemas.infrastructure import PortInfo, TechnologyInfo

# Prefer higher-signal fingerprint sources when names collide.
_SOURCE_RANK = {
    "whatweb": 50,
    "wappalyzer": 45,
    "httpx": 40,
    "server-header": 30,
    "nmap": 25,
    "header-heuristic": 15,
    "title-heuristic": 10,
}


def _rank(source: Optional[str]) -> int:
    return _SOURCE_RANK.get((source or "").lower(), 0)


def _as_tech(item: Union[TechnologyInfo, dict[str, Any]]) -> Optional[TechnologyInfo]:
    if isinstance(item, TechnologyInfo):
        name = (item.name or "").strip()
        if not name:
            return None
        return item
    if not isinstance(item, dict):
        return None
    name = str(item.get("name") or "").strip()
    if not name:
        return None
    return TechnologyInfo.model_validate(item)


def technologies_from_nmap_ports(
    ports: Sequence[PortInfo],
) -> list[TechnologyInfo]:
    """Map confirmed Nmap service/version hints into TechnologyInfo rows."""
    out: list[TechnologyInfo] = []
    seen: set[str] = set()
    for p in ports:
        service = (p.service or "").strip()
        if not service or service.lower() in {"unknown", "tcpwrapped"}:
            continue
        key = service.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(
            TechnologyInfo(
                name=service,
                version=(p.version or None),
                confidence=float(p.confidence or 0.55),
                categories=["Network Service"],
                source="nmap",
            )
        )
    return out


def technologies_from_httpx(
    *,
    tech_names: Optional[Iterable[str]] = None,
    server: Optional[str] = None,
) -> list[TechnologyInfo]:
    out: list[TechnologyInfo] = []
    for name in tech_names or []:
        n = str(name).strip()
        if not n:
            continue
        out.append(
            TechnologyInfo(name=n, confidence=0.5, categories=[], source="httpx")
        )
    if server:
        s = str(server).strip()
        if s:
            out.append(
                TechnologyInfo(
                    name=s.split("/")[0],
                    version=s.split("/")[1] if "/" in s else None,
                    confidence=0.55,
                    categories=["Web Server"],
                    source="server-header",
                )
            )
    return out


def merge_technologies(
    *groups: Iterable[Union[TechnologyInfo, dict[str, Any]]],
) -> list[TechnologyInfo]:
    """Deduplicate by case-insensitive name.

    On collision keep the highest confidence; ties prefer a versioned row and
    a higher-ranked source (whatweb > httpx > nmap > heuristics).
    """
    best: dict[str, TechnologyInfo] = {}
    for group in groups:
        for raw in group or []:
            tech = _as_tech(raw)
            if tech is None:
                continue
            key = tech.name.lower()
            prev = best.get(key)
            if prev is None:
                best[key] = tech
                continue
            prev_conf = float(prev.confidence or 0.0)
            cur_conf = float(tech.confidence or 0.0)
            replace = False
            if cur_conf > prev_conf:
                replace = True
            elif cur_conf == prev_conf:
                if tech.version and not prev.version:
                    replace = True
                elif bool(tech.version) == bool(prev.version) and _rank(
                    tech.source
                ) > _rank(prev.source):
                    replace = True
            if replace:
                # Preserve categories from both when replacing.
                cats = list(prev.categories or [])
                for c in tech.categories or []:
                    if c not in cats:
                        cats.append(c)
                best[key] = TechnologyInfo(
                    name=tech.name,
                    version=tech.version or prev.version,
                    confidence=tech.confidence,
                    categories=cats or list(tech.categories or []),
                    source=tech.source or prev.source,
                )
            else:
                cats = list(prev.categories or [])
                for c in tech.categories or []:
                    if c not in cats:
                        cats.append(c)
                if cats != list(prev.categories or []):
                    best[key] = TechnologyInfo(
                        name=prev.name,
                        version=prev.version or tech.version,
                        confidence=prev.confidence,
                        categories=cats,
                        source=prev.source or tech.source,
                    )
    return list(best.values())
