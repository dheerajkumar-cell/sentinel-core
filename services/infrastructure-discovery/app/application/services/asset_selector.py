"""Select Live + Internet-Reachable assets and enrich with Discovery IPs."""

from __future__ import annotations

from typing import Any, Optional
from uuid import uuid4

from app.domain.schemas.infrastructure import AssetInfrastructure


def _ip_index_from_discovery(discovery_result: Optional[dict[str, Any]]) -> dict[str, list[str]]:
    """Map hostname/FQDN → resolved IPv4 + IPv6 from the discovery object."""
    index: dict[str, list[str]] = {}
    if not discovery_result:
        return index

    def _add(host: str, ips: list[str]) -> None:
        key = host.strip().lower().rstrip(".")
        if not key:
            return
        bucket = index.setdefault(key, [])
        for ip in ips:
            ip_s = str(ip).strip()
            if ip_s and ip_s not in bucket:
                bucket.append(ip_s)

    for sub in discovery_result.get("subdomains") or []:
        if not isinstance(sub, dict):
            continue
        fqdn = str(sub.get("fqdn") or sub.get("hostname") or "")
        ips = [str(x) for x in (sub.get("resolved_ips") or sub.get("ip") or []) if x]
        # Also pick up explicit ipv6 lists when present
        ips += [str(x) for x in (sub.get("ipv6") or sub.get("resolved_ipv6") or []) if x]
        _add(fqdn, ips)
        if sub.get("hostname") and sub.get("hostname") != fqdn:
            _add(str(sub["hostname"]), ips)

    for row in discovery_result.get("resolved_ips") or []:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip") or "").strip()
        if not ip:
            continue
        for host in row.get("hostnames") or []:
            _add(str(host), [ip])

    root = discovery_result.get("root_domain") or discovery_result.get("domain")
    if root:
        # Root may appear only via related resolved_ips / target value
        pass

    return index


def select_scannable_assets(
    classification_result: dict[str, Any],
    *,
    discovery_result: Optional[dict[str, Any]] = None,
    intelligence_profile: Optional[dict[str, Any]] = None,
    include_internal: bool = False,
    include_dead: bool = False,
    max_assets: int = 200,
) -> tuple[list[dict[str, Any]], list[AssetInfrastructure]]:
    """Return (to_scan, skipped_placeholders).

    Consumes classification (Live + Internet-Reachable) and enriches each asset
    with all resolved IPv4/IPv6 addresses from the upstream Discovery /
    Intelligence objects (root domain, subdomains, resolved IPs).
    """
    selected: list[dict[str, Any]] = []
    skipped: list[AssetInfrastructure] = []
    ip_index = _ip_index_from_discovery(discovery_result)

    # Intelligence profile may also carry resolved IP hints
    if intelligence_profile and isinstance(intelligence_profile, dict):
        for host, ips in (intelligence_profile.get("resolved_ips_by_host") or {}).items():
            if isinstance(ips, list):
                bucket = ip_index.setdefault(str(host).lower().rstrip("."), [])
                for ip in ips:
                    ip_s = str(ip).strip()
                    if ip_s and ip_s not in bucket:
                        bucket.append(ip_s)

    for raw in classification_result.get("assets") or []:
        if not isinstance(raw, dict):
            continue
        hostname = str(raw.get("fqdn") or raw.get("hostname") or "").strip()
        if not hostname:
            continue
        state = str(raw.get("asset_state") or "").strip()
        exposure = str(raw.get("exposure") or "").strip()
        internet_reachable = raw.get("internet_reachable")
        ips = [str(x) for x in (raw.get("ip") or []) if x]
        # Merge discovery IPv4 + IPv6 for this hostname
        for extra in ip_index.get(hostname.lower().rstrip("."), []):
            if extra not in ips:
                ips.append(extra)
        asset_id = str(raw.get("asset_id") or uuid4())

        # Prefer the explicit internet_reachable flag; fall back to External exposure.
        is_internet_reachable = (
            bool(internet_reachable)
            if internet_reachable is not None
            else exposure == "External"
        )

        reasons: list[str] = []
        if state != "Live" and not include_dead:
            reasons.append(f"asset_state={state or 'Unknown'} (not Live)")
        if not is_internet_reachable and not include_internal:
            reasons.append(
                f"internet_reachable={internet_reachable if internet_reachable is not None else 'unknown'}, "
                f"exposure={exposure or 'Unknown'} (not internet-reachable)"
            )

        if reasons:
            skipped.append(
                AssetInfrastructure(
                    asset_id=asset_id,
                    asset=hostname,
                    hostname=hostname,
                    ip=ips,
                    skipped=True,
                    skipped_reason="; ".join(reasons),
                    scan_metadata={"classification": {
                        "asset_state": state,
                        "exposure": exposure,
                        "internet_reachable": internet_reachable,
                    }},
                )
            )
            continue

        selected.append(
            {
                "asset_id": asset_id,
                "hostname": raw.get("hostname") or hostname,
                "fqdn": hostname,
                "ip": ips,
                "asset_state": state,
                "exposure": exposure,
                "internet_reachable": is_internet_reachable,
            }
        )

    return selected[:max_assets], skipped
