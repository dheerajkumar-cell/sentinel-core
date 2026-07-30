"""Passive Asset Classification Engine.

Classifies discovered assets using DNS records and IP analysis.
Does NOT vulnerability-scan.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional

from app.domain.schemas.classification import (
    AssetClassification,
    AssetClassificationObject,
    ClassificationSummary,
)

# Well-known dangling / takeover CNAME fingerprints (passive intel only).
DANGLING_CNAME_SUFFIXES: tuple[tuple[str, str], ...] = (
    ("azure", ".azurewebsites.net"),
    ("azure", ".cloudapp.net"),
    ("azure", ".cloudapp.azure.com"),
    ("azure", ".trafficmanager.net"),
    ("azure", ".blob.core.windows.net"),
    ("azure", ".azurefd.net"),
    ("aws", ".amazonaws.com"),
    ("aws", ".elasticbeanstalk.com"),
    ("aws", ".s3.amazonaws.com"),
    ("aws", ".s3-website"),
    ("cloudfront", ".cloudfront.net"),
    ("github", ".github.io"),
    ("github", ".githubusercontent.com"),
    ("heroku", ".herokuapp.com"),
    ("heroku", ".herokudns.com"),
    ("netlify", ".netlify.app"),
    ("netlify", ".netlify.com"),
    ("vercel", ".vercel.app"),
    ("vercel", ".now.sh"),
    ("render", ".onrender.com"),
    ("fly.io", ".fly.dev"),
    ("gitlab", ".gitlab.io"),
    ("pantheon", ".pantheonsite.io"),
    ("shopify", ".myshopify.com"),
    ("tumblr", ".tumblr.com"),
    ("wordpress", ".wordpress.com"),
    ("surge", ".surge.sh"),
    ("bitbucket", ".bitbucket.io"),
)

CDN_CNAME_HINTS: tuple[tuple[str, str], ...] = (
    ("Cloudflare", "cloudflare"),
    ("Cloudflare", "cdn.cloudflare"),
    ("Fastly", "fastly"),
    ("Fastly", "fastlylb"),
    ("Akamai", "akamai"),
    ("Akamai", "akamaiedge"),
    ("Akamai", "edgekey"),
    ("CloudFront", "cloudfront.net"),
    ("Azure CDN", "azureedge.net"),
    ("Azure Front Door", "azurefd.net"),
    ("Google Cloud CDN", "googleusercontent"),
    ("KeyCDN", "kxcdn.com"),
    ("BunnyCDN", "b-cdn.net"),
)

CLOUD_CNAME_HINTS: tuple[tuple[str, str], ...] = (
    ("AWS", "amazonaws.com"),
    ("AWS", "awsglobalaccelerator.com"),
    ("AWS", "elasticbeanstalk.com"),
    ("Azure", "azurewebsites.net"),
    ("Azure", "cloudapp.azure.com"),
    ("Azure", "blob.core.windows.net"),
    ("Google Cloud", "googleusercontent.com"),
    ("Google Cloud", "appspot.com"),
    ("Google Cloud", "run.app"),
    ("Oracle", "oraclecloud.com"),
    ("DigitalOcean", "digitalocean.com"),
    ("DigitalOcean", "ondigitalocean.app"),
    ("Linode", "linode.com"),
    ("Linode", "linodeobjects.com"),
    ("Vercel", "vercel.app"),
    ("Netlify", "netlify.app"),
    ("Render", "onrender.com"),
    ("Fly.io", "fly.dev"),
    ("Cloudflare", "pages.dev"),
    ("Cloudflare", "workers.dev"),
)

LB_HINTS: tuple[str, ...] = (
    "elb.amazonaws.com",
    "elbacct",
    "azure-api.net",
    "trafficmanager.net",
    "loadbalancer",
    "lb.",
    "nlb.",
    "alb.",
)

PROXY_HINTS: tuple[str, ...] = (
    "cloudflare",
    "fastly",
    "akamai",
    "imperva",
    "incapsula",
    "sucuri",
    "stackpath",
)

# RFC1918 + special-use ranges via ipaddress (no hardcoded octet lists in logic).
_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",  # unique local
))
_LOOPBACK_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128"))
_LINK_LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("169.254.0.0/16", "fe80::/10")
)


def _parse_ip(value: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def classify_ip_network_type(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str:
    for net in _LOOPBACK_NETWORKS:
        if ip in net:
            return "loopback"
    for net in _LINK_LOCAL_NETWORKS:
        if ip in net:
            return "link_local"
    # Prefer stdlib flags + RFC1918 networks
    if any(ip in net for net in _PRIVATE_NETWORKS) or getattr(ip, "is_private", False):
        # Exclude public-but-is_private edge cases carefully: is_private covers RFC1918
        if not ip.is_global:
            return "private"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_global or (not ip.is_private and not ip.is_reserved and not ip.is_multicast):
        return "public"
    if ip.is_private:
        return "private"
    return "unknown"


def classify_exposure_for_ips(ips: list[str]) -> tuple[str, str, list[str]]:
    """Return (exposure, network_type, reasoning)."""
    if not ips:
        return "Unknown", "unknown", ["No resolved IPs available for exposure classification"]

    types: list[str] = []
    reasons: list[str] = []
    for raw in ips:
        parsed = _parse_ip(raw)
        if parsed is None:
            reasons.append(f"Unparseable IP '{raw}'")
            continue
        ntype = classify_ip_network_type(parsed)
        types.append(ntype)
        reasons.append(f"{raw} → {ntype}")

    if not types:
        return "Unknown", "unknown", reasons or ["No valid IPs"]

    unique = set(types)
    if unique == {"public"}:
        return "External", "public", reasons
    if unique <= {"private", "loopback", "link_local"}:
        # Internal if any private; loopback/link-local alone still Internal-ish
        if "private" in unique:
            return "Internal", "private" if unique == {"private"} else "mixed", reasons
        return "Internal", next(iter(unique)), reasons
    if "public" in unique and unique & {"private", "loopback", "link_local"}:
        return "External", "mixed", reasons + ["Mixed public/private addresses; treating as External"]
    if "public" in unique:
        return "External", "public", reasons
    return "Unknown", "mixed" if len(unique) > 1 else next(iter(unique)), reasons


def _records_map(raw: Any) -> dict[str, list[str]]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, list[str]] = {}
    for k, v in raw.items():
        key = str(k).upper()
        if isinstance(v, list):
            out[key] = [str(x).rstrip(".") for x in v]
        elif v is not None:
            out[key] = [str(v).rstrip(".")]
    return out


def _match_suffix(value: str, suffix: str) -> bool:
    v = value.lower().rstrip(".")
    s = suffix.lower().rstrip(".")
    return v == s or v.endswith(s) or s in v


def detect_dangling(records: dict[str, list[str]]) -> tuple[str, Optional[str], list[str]]:
    """Return (dangling_status, provider_hint, reasoning)."""
    reasons: list[str] = []
    cnames = records.get("CNAME", [])
    a_recs = records.get("A", [])
    aaaa = records.get("AAAA", [])

    if not cnames and not a_recs and not aaaa and not records.get("NS") and not records.get("MX"):
        return "Unknown", None, ["Insufficient DNS records for dangling analysis"]

    for cname in cnames:
        for provider, suffix in DANGLING_CNAME_SUFFIXES:
            if _match_suffix(cname, suffix):
                if not a_recs and not aaaa:
                    reasons.append(
                        f"CNAME {cname} matches {provider} fingerprint ({suffix}) "
                        "with no A/AAAA — Potential Dangling"
                    )
                    return "Potential Dangling", provider, reasons
                reasons.append(
                    f"CNAME {cname} matches {provider} fingerprint but has address records"
                )
                return "Healthy", provider, reasons

    # Broken: CNAME present but empty target or NXDOMAIN marker in evidence
    for cname in cnames:
        if not cname or cname.lower() in {"", ".", "nxdomain"}:
            return "Broken DNS", None, [f"Broken/empty CNAME target: '{cname}'"]

    if (a_recs or aaaa or cnames) and not reasons:
        return "Healthy", None, ["Address or alias records present; no dangling fingerprint"]
    if records.get("NS") or records.get("MX") or records.get("TXT") or records.get("SOA"):
        return "Healthy", None, ["Non-address DNS records present"]
    return "Unknown", None, reasons or ["Unable to determine dangling status"]


def detect_cloud_cdn_lb_proxy(
    records: dict[str, list[str]],
    cloud_hints_from_intel: Optional[list[str]] = None,
) -> tuple[Optional[str], Optional[str], Optional[str], Optional[str], list[str], float]:
    """Return cloud, cdn, lb, proxy, reasons, confidence bump."""
    reasons: list[str] = []
    cloud: Optional[str] = None
    cdn: Optional[str] = None
    lb: Optional[str] = None
    proxy: Optional[str] = None
    conf = 0.0

    haystacks = []
    for rr in ("CNAME", "NS", "MX", "TXT", "A", "AAAA"):
        haystacks.extend(records.get(rr, []))
    blob = " ".join(haystacks).lower()

    for name, needle in CLOUD_CNAME_HINTS:
        if needle in blob:
            cloud = name
            reasons.append(f"Cloud provider hint: {name} ({needle})")
            conf += 0.25
            break

    for name, needle in CDN_CNAME_HINTS:
        if needle in blob:
            cdn = name
            reasons.append(f"CDN hint: {name} ({needle})")
            conf += 0.2
            break

    for needle in LB_HINTS:
        if needle in blob:
            lb = needle
            reasons.append(f"Load balancer hint: {needle}")
            conf += 0.15
            break

    for needle in PROXY_HINTS:
        if needle in blob:
            proxy = needle
            reasons.append(f"Reverse proxy / edge hint: {needle}")
            conf += 0.1
            break

    if cloud_hints_from_intel:
        for h in cloud_hints_from_intel:
            if h and not cloud:
                cloud = str(h)
                reasons.append(f"Cloud hint from intelligence profile: {h}")
                conf += 0.15
                break

    return cloud, cdn, lb, proxy, reasons, min(conf, 0.6)


def detect_email_config(records: dict[str, list[str]]) -> tuple[Optional[bool], list[str]]:
    mx = records.get("MX", [])
    txt = [t.lower() for t in records.get("TXT", [])]
    reasons: list[str] = []
    has_spf = any("v=spf1" in t for t in txt)
    has_dmarc = any("v=dmarc1" in t for t in txt)
    if mx or has_spf or has_dmarc:
        ok = bool(mx) and has_spf
        if mx:
            reasons.append(f"MX present ({len(mx)})")
        if has_spf:
            reasons.append("SPF TXT present")
        if has_dmarc:
            reasons.append("DMARC TXT present")
        if not mx:
            reasons.append("SPF/DMARC without MX — email misconfigured or inbound unused")
            return False, reasons
        if not has_spf:
            reasons.append("MX without SPF")
            return False, reasons
        return True, reasons
    return None, ["No MX/SPF/DMARC signals on this hostname"]


def detect_wildcard(hostname: str, records: dict[str, list[str]], discovery_sources: list[str]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if hostname.startswith("*.") or hostname.startswith("*."):
        return True, ["Hostname is a wildcard label"]
    # TXT/SOA sometimes mention wildcards; also discovery plugins may flag
    blob = " ".join(sum(records.values(), [])).lower()
    if "wildcard" in blob or re.search(r"\*\.", blob):
        reasons.append("Wildcard marker in DNS records")
        return True, reasons
    if any("wildcard" in s.lower() for s in discovery_sources):
        return True, ["Discovery source indicated wildcard"]
    return False, []


def classify_live_state(
    status: Optional[str],
    ips: list[str],
    dangling: str,
) -> tuple[str, list[str]]:
    reasons: list[str] = []
    st = (status or "").lower()
    if dangling == "Broken DNS":
        return "Dead", ["Broken DNS — treating as Dead"]
    if st in {"resolved"} and ips:
        return "Live", [f"Discovery status={status} with {len(ips)} IP(s)"]
    if st in {"unresolved", "invalid"}:
        return "Dead", [f"Discovery status={status}"]
    if ips:
        return "Live", ["Has resolved IPs"]
    if st in {"discovered"} and not ips:
        return "Unknown", ["Discovered but unresolved"]
    if dangling == "Potential Dangling":
        return "Dead", ["Dangling candidate without resolvable addresses"]
    return "Unknown", ["Insufficient signals for live/dead"]


def dns_health_from_signals(
    *,
    dangling: str,
    wildcard: bool,
    email_ok: Optional[bool],
    live: str,
    has_records: bool,
) -> tuple[str, list[str]]:
    reasons: list[str] = []
    if wildcard:
        return "Wildcard", ["Wildcard DNS configuration detected"]
    if dangling == "Potential Dangling":
        return "Dangling Candidate", ["Dangling DNS candidate fingerprints matched"]
    if dangling == "Broken DNS" or live == "Dead" and not has_records:
        return "Broken", ["Broken or empty DNS"]
    if email_ok is False:
        reasons.append("Email DNS incomplete (MX/SPF)")
        return "Misconfigured", reasons
    if dangling == "Healthy" and live in {"Live", "Unknown"}:
        return "Healthy", ["No dangling/broken signals"]
    if has_records:
        return "Healthy", ["DNS records present"]
    return "Unknown", ["DNS health undetermined"]


def _intel_cloud_names(intelligence: Optional[dict[str, Any]]) -> list[str]:
    if not intelligence:
        return []
    names: list[str] = []
    for item in intelligence.get("cloud") or []:
        if isinstance(item, dict):
            for key in ("provider", "service", "name"):
                if item.get(key):
                    names.append(str(item[key]))
        elif item:
            names.append(str(item))
    return names


def classify_asset(
    *,
    hostname: str,
    fqdn: str,
    ips: list[str],
    records: dict[str, list[str]],
    status: Optional[str] = None,
    dnssec: Optional[bool] = None,
    discovery_sources: Optional[list[str]] = None,
    intelligence: Optional[dict[str, Any]] = None,
    asset_type: str = "hostname",
) -> AssetClassification:
    reasoning: list[str] = []
    sources = discovery_sources or []
    recs = _records_map(records)

    exposure, network_type, exp_reasons = classify_exposure_for_ips(ips)
    reasoning.extend(exp_reasons)

    dangling, dangling_provider, dang_reasons = detect_dangling(recs)
    reasoning.extend(dang_reasons)

    cloud, cdn, lb, proxy, cloud_reasons, cloud_conf = detect_cloud_cdn_lb_proxy(
        recs, _intel_cloud_names(intelligence)
    )
    if dangling_provider and not cloud:
        # Map dangling fingerprint provider to cloud when obvious
        mapping = {
            "aws": "AWS",
            "azure": "Azure",
            "cloudfront": "AWS",
            "vercel": "Vercel",
            "netlify": "Netlify",
            "render": "Render",
            "fly.io": "Fly.io",
            "github": "GitHub Pages",
            "heroku": "Heroku",
            "gitlab": "GitLab Pages",
        }
        cloud = mapping.get(dangling_provider.lower(), dangling_provider)
    reasoning.extend(cloud_reasons)

    email_ok, email_reasons = detect_email_config(recs)
    reasoning.extend(email_reasons)

    wildcard, wild_reasons = detect_wildcard(fqdn or hostname, recs, sources)
    reasoning.extend(wild_reasons)

    live, live_reasons = classify_live_state(status, ips, dangling)
    reasoning.extend(live_reasons)

    has_records = bool(recs)
    health, health_reasons = dns_health_from_signals(
        dangling=dangling,
        wildcard=wildcard,
        email_ok=email_ok,
        live=live,
        has_records=has_records,
    )
    reasoning.extend(health_reasons)

    internet_reachable: bool | None
    if exposure == "External" and live == "Live":
        internet_reachable = True
    elif exposure == "Internal":
        internet_reachable = False
    elif live == "Dead":
        internet_reachable = False
    else:
        internet_reachable = None

    # Stale: discovery said resolved historically but now no IPs / dangling
    dns_stale: bool | None = None
    if status == "resolved" and not ips:
        dns_stale = True
        reasoning.append("Marked resolved by discovery but no current IPs — possibly stale")
    elif live == "Live" and ips:
        dns_stale = False

    conf = 0.35
    if ips:
        conf += 0.2
    if has_records:
        conf += 0.15
    conf += cloud_conf
    if dangling != "Unknown":
        conf += 0.1
    if dnssec is not None:
        conf += 0.05
    conf = round(min(conf, 0.99), 2)

    nested = {
        "asset_state": live,
        "exposure": exposure,
        "internet_reachable": internet_reachable,
        "network_type": network_type,
        "cloud_provider": cloud,
        "cdn": cdn,
        "load_balancer": lb,
        "reverse_proxy": proxy,
        "dns_health": health,
        "dnssec": dnssec,
        "wildcard_dns": wildcard,
        "confidence": conf,
        "reasoning": reasoning,
    }

    return AssetClassification(
        hostname=hostname,
        fqdn=fqdn or hostname,
        ip=ips,
        asset_type=asset_type,
        asset_state=live,  # type: ignore[arg-type]
        exposure=exposure,  # type: ignore[arg-type]
        internet_reachable=internet_reachable,
        network_type=network_type,  # type: ignore[arg-type]
        cloud_provider=cloud,
        cdn=cdn,
        load_balancer=lb,
        reverse_proxy=proxy,
        dns_health=health,  # type: ignore[arg-type]
        dangling_candidate=dangling,  # type: ignore[arg-type]
        dnssec=dnssec,
        email_configured=email_ok,
        dns_stale=dns_stale,
        wildcard_dns=wildcard,
        confidence=conf,
        reasoning=reasoning,
        evidence={
            "records": recs,
            "discovery_status": status,
            "discovery_sources": sources,
        },
        classification=nested,
    )


def build_summary(assets: list[AssetClassification]) -> ClassificationSummary:
    return ClassificationSummary(
        total_assets=len(assets),
        external_assets=sum(1 for a in assets if a.exposure == "External"),
        internal_assets=sum(1 for a in assets if a.exposure == "Internal"),
        unknown_assets=sum(1 for a in assets if a.exposure == "Unknown"),
        live_assets=sum(1 for a in assets if a.asset_state == "Live"),
        dead_assets=sum(1 for a in assets if a.asset_state == "Dead"),
        dangling_dns_candidates=sum(
            1 for a in assets if a.dangling_candidate == "Potential Dangling"
        ),
        broken_dns_records=sum(
            1
            for a in assets
            if a.dangling_candidate == "Broken DNS" or a.dns_health == "Broken"
        ),
        wildcard_dns=sum(1 for a in assets if a.wildcard_dns),
        cloud_hosted_assets=sum(1 for a in assets if a.cloud_provider),
        cdn_protected_assets=sum(1 for a in assets if a.cdn),
    )


def classify_discovery_result(
    discovery: dict[str, Any],
    *,
    intelligence: Optional[dict[str, Any]] = None,
) -> AssetClassificationObject:
    """Enrich an AssetDiscoveryObject into an AssetClassificationObject."""
    target = discovery.get("target") or {}
    assets: list[AssetClassification] = []
    seen: set[str] = set()

    for sub in discovery.get("subdomains") or []:
        if not isinstance(sub, dict):
            continue
        fqdn = str(sub.get("fqdn") or sub.get("hostname") or "").strip().lower()
        if not fqdn or fqdn in seen:
            continue
        seen.add(fqdn)
        hostname = str(sub.get("hostname") or fqdn.split(".")[0])
        ips = [str(x) for x in (sub.get("resolved_ips") or [])]
        records = sub.get("records") or {}
        assets.append(
            classify_asset(
                hostname=hostname,
                fqdn=fqdn,
                ips=ips,
                records=records if isinstance(records, dict) else {},
                status=sub.get("status"),
                dnssec=sub.get("dnssec"),
                discovery_sources=list(sub.get("discovery_source") or []),
                intelligence=intelligence,
            )
        )

    # Also classify standalone resolved IPs not tied to a subdomain row
    for ip_row in discovery.get("resolved_ips") or []:
        if not isinstance(ip_row, dict):
            continue
        ip = str(ip_row.get("ip") or "").strip()
        if not ip:
            continue
        key = f"ip:{ip}"
        if key in seen:
            continue
        # Skip if already covered via a hostname
        if any(ip in a.ip for a in assets):
            continue
        seen.add(key)
        assets.append(
            classify_asset(
                hostname=ip,
                fqdn=ip,
                ips=[ip],
                records={},
                status="resolved",
                asset_type="ip",
                intelligence=intelligence,
            )
        )

    root = discovery.get("root_domain") or {}
    root_domain = ""
    if isinstance(root, dict):
        root_domain = str(root.get("domain") or "")
    elif isinstance(root, str):
        root_domain = root

    obj = AssetClassificationObject(
        target=target if isinstance(target, dict) else {"value": str(target)},
        classified_at=__import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ),
        assets=assets,
        summary=build_summary(assets),
        source_refs={
            "root_domain": root_domain,
            "discovery_schema_version": discovery.get("schema_version"),
            "has_intelligence": bool(intelligence),
        },
        pipeline_status={
            "stage": "asset_classification",
            "status": "completed",
            "next_stage": "asset_scan_report",
            "asset_count": len(assets),
        },
    )
    return obj
