"""Assemble the canonical Asset Intelligence Object from adapter outputs."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID, uuid4

from app.domain.entities.profile import TargetInput, TargetKind
from app.domain.schemas.asset_intelligence import (
    AdapterDiagnostic,
    AdapterDiagnostics,
    AssetInformation,
    AssetIntelligenceObject,
    AssetRelationships,
    CertificateDetail,
    CertificateIntelligence,
    CloudDetection,
    CloudIntelligence,
    Confidence,
    DnsIntelligence,
    EmailSecurity,
    InfrastructureIntelligence,
    InfrastructureIpEnrichment,
    PassiveOsint,
    PassiveOsintProviderResult,
    PipelineRecommendation,
    PipelineRecommendations,
    QualityMetrics,
    RelationshipEdge,
    ScanMetadata,
    SecurityHint,
    SecurityIntelligenceHints,
    SubdomainIntelligence,
    TechnologyHint,
    TechnologyHints,
)

WORKFLOW_VERSION = "2.0.0"
ADAPTER_VERSIONS = {
    "dns": "1.1.0",
    "whois": "1.1.0",
    "asn": "1.1.0",
    "certificates": "1.1.0",
    "cloud": "1.2.0",
    "organization": "1.1.0",
    "passive_osint": "1.2.0",
    "enrichment": "2.0.0",
}

TECH_PATTERNS: list[tuple[str, tuple[str, ...], str]] = [
    ("Google Workspace", ("google-site-verification", "aspmx.l.google.com", "_google."), "saas"),
    ("Microsoft 365", ("protection.outlook.com", "microsoft", "ms=ms"), "saas"),
    ("Atlassian", ("atlassian", "jira", "confluence"), "saas"),
    ("Notion", ("notion.", "notion.so"), "saas"),
    ("Anthropic", ("anthropic",), "saas"),
    ("GitHub", ("github.io", "github.com", "githubusercontent"), "dev"),
    ("Vercel", ("vercel", "vercel-dns"), "hosting"),
    ("Netlify", ("netlify",), "hosting"),
    ("Cloudflare", ("cloudflare",), "cdn"),
    ("AWS Route53", ("awsdns", "amazonaws.com"), "dns"),
]

CLOUD_SERVICE_PATTERNS: list[tuple[str, str, str, tuple[str, ...]]] = [
    ("AWS", "CloudFront", "cdn", ("cloudfront.net",)),
    ("AWS", "S3", "storage", ("s3.amazonaws.com", "s3-website")),
    ("AWS", "ELB", "lb", ("elb.amazonaws.com", "elbv2")),
    ("AWS", "Route53", "dns", ("awsdns",)),
    ("Azure", "Front Door", "cdn", ("azurefd.net",)),
    ("Azure", "Blob Storage", "storage", ("blob.core.windows.net",)),
    ("GCP", "Cloud CDN", "cdn", ("googleusercontent.com",)),
    ("Cloudflare", "CDN/WAF", "cdn", ("cloudflare",)),
    ("Cloudflare", "WAF", "waf", ("cloudflare",)),
    ("Fastly", "CDN", "cdn", ("fastly",)),
    ("Akamai", "CDN", "cdn", ("akamai", "edgekey.net")),
    ("DigitalOcean", "Droplet/LB", "cloud", ("digitalocean", "ondigitalocean")),
    ("Oracle Cloud", "OCI", "cloud", ("oraclecloud", "oci.")),
    ("Kubernetes", "Ingress", "k8s", ("ingress", "svc.cluster.local")),
]

MAIL_PROVIDERS: list[tuple[str, tuple[str, ...]]] = [
    ("Google Workspace", ("aspmx.l.google.com", "google.com", "googlemail")),
    ("Microsoft 365", ("mail.protection.outlook.com", "outlook.com")),
    ("Proofpoint", ("pphosted.com", "proofpoint")),
    ("Mimecast", ("mimecast",)),
    ("Barracuda", ("barracuda",)),
    ("Zoho", ("zoho",)),
]


def _root_domain(value: str, kind: TargetKind) -> Optional[str]:
    if kind != TargetKind.DOMAIN:
        return None
    host = value.strip(".").lower()
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _ips_from_dns(dns: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    v4, v6 = [], []
    for rr in dns:
        val = str(rr.get("value") or "").split()[0]
        if rr.get("type") == "A" and val:
            v4.append(val)
        elif rr.get("type") == "AAAA" and val:
            v6.append(val)
    return sorted(set(v4)), sorted(set(v6))


def _group_dns(dns: list[dict[str, Any]], dnssec_meta: dict[str, Any]) -> DnsIntelligence:
    grouped: dict[str, list] = {
        "A": [],
        "AAAA": [],
        "MX": [],
        "TXT": [],
        "CAA": [],
        "NS": [],
        "SOA": [],
        "SRV": [],
        "PTR": [],
        "CNAME": [],
    }
    ttls: list[int] = []
    for rr in dns:
        rtype = str(rr.get("type") or "")
        if rtype in grouped:
            grouped[rtype].append(rr)
        ttl = rr.get("ttl")
        if isinstance(ttl, int):
            ttls.append(ttl)
    ttl_analysis: dict[str, Any] = {}
    if ttls:
        ttl_analysis = {
            "min": min(ttls),
            "max": max(ttls),
            "avg": round(sum(ttls) / len(ttls), 2),
            "count": len(ttls),
        }
    return DnsIntelligence(
        A=grouped["A"],
        AAAA=grouped["AAAA"],
        MX=grouped["MX"],
        TXT=grouped["TXT"],
        CAA=grouped["CAA"],
        NS=grouped["NS"],
        SOA=grouped["SOA"],
        SRV=grouped["SRV"],
        PTR=grouped["PTR"],
        CNAME=grouped["CNAME"],
        dnssec=dnssec_meta or {},
        zone_transfer_status="not_tested_passive_only",
        ttl_analysis=ttl_analysis,
    )


def _email_security(dns: list[dict[str, Any]]) -> EmailSecurity:
    txts = [str(r.get("value") or "") for r in dns if r.get("type") == "TXT"]
    mxs = [str(r.get("value") or "") for r in dns if r.get("type") == "MX"]
    spf = next((t for t in txts if "v=spf1" in t.lower()), None)
    dmarc = next((t for t in txts if "v=dmarc1" in t.lower()), None)
    dkim = next((t for t in txts if "dkim" in t.lower() or "v=dkim1" in t.lower()), None)
    missing = []
    if not spf:
        missing.append("SPF")
    if not dmarc:
        missing.append("DMARC")
    if not dkim:
        missing.append("DKIM")
    if not mxs:
        missing.append("MX")

    provider = None
    hay = " ".join(mxs + txts).lower()
    for name, needles in MAIL_PROVIDERS:
        if any(n in hay for n in needles):
            provider = name
            break

    score = 0.0
    score += 0.3 if spf else 0.0
    score += 0.35 if dmarc else 0.0
    score += 0.2 if dkim else 0.0
    score += 0.15 if mxs else 0.0
    return EmailSecurity(
        spf=spf,
        spf_present=bool(spf),
        dkim=dkim,
        dkim_present=bool(dkim),
        dmarc=dmarc,
        dmarc_present=bool(dmarc),
        mx=mxs,
        mail_provider=provider,
        email_security_score=round(score, 3),
        missing_configurations=missing,
    )


def _tech_hints(dns: list[dict[str, Any]], whois: dict[str, Any], related: list[str]) -> TechnologyHints:
    hay = " ".join(
        [str(r.get("value") or "") for r in dns]
        + [str(whois.get("registrar") or ""), str(whois.get("name_servers") or "")]
        + related
    ).lower()
    hints: list[TechnologyHint] = []
    for name, needles, cat in TECH_PATTERNS:
        hits = [n for n in needles if n in hay]
        if hits:
            hints.append(
                TechnologyHint(
                    name=name,
                    confidence=min(0.95, 0.5 + 0.1 * len(hits)),
                    evidence=hits[:5],
                    category=cat,
                )
            )
    return TechnologyHints(hints=hints)


def _cloud_enriched(dns: list[dict[str, Any]], whois: dict[str, Any], asn: list[dict[str, Any]], legacy_cloud: list[dict[str, Any]]) -> CloudIntelligence:
    hay = " ".join(
        [str(r.get("value") or "") for r in dns]
        + [str(whois.get("name_servers") or ""), str(whois.get("registrar") or "")]
        + [str(a.get("name") or "") + " " + str(a.get("description") or "") for a in asn]
    ).lower()
    detections: list[CloudDetection] = []
    seen = set()
    for provider, service, category, needles in CLOUD_SERVICE_PATTERNS:
        hits = [n for n in needles if n in hay]
        if not hits:
            continue
        key = (provider, service)
        if key in seen:
            continue
        seen.add(key)
        detections.append(
            CloudDetection(
                provider=provider,
                service=service,
                confidence=min(0.95, 0.5 + 0.12 * len(hits)),
                evidence=hits[:5],
                category=category,
            )
        )
    # Merge legacy cloud detections
    for item in legacy_cloud:
        provider = str(item.get("provider") or "Unknown")
        key = (provider, item.get("service") or item.get("category") or "general")
        if key in seen:
            continue
        seen.add(key)
        detections.append(
            CloudDetection(
                provider=provider,
                service=str(item.get("service") or item.get("category") or "general"),
                confidence=float(item.get("confidence") or 0.5),
                evidence=list(item.get("evidence") or [])[:5],
                category=str(item.get("category") or "cloud"),
            )
        )
    return CloudIntelligence(detections=detections)


def _certs_enriched(certs: list[dict[str, Any]]) -> CertificateIntelligence:
    details: list[CertificateDetail] = []
    for c in certs:
        names = c.get("name_value") or []
        if isinstance(names, str):
            names = [n.strip() for n in names.split("\n") if n.strip()]
        details.append(
            CertificateDetail(
                issuer=c.get("issuer") or c.get("issuer_name"),
                subject=c.get("common_name") or c.get("subject"),
                san=list(names),
                wildcard=bool(c.get("wildcard")),
                not_before=c.get("not_before"),
                not_after=c.get("not_after"),
                expiry=c.get("not_after"),
                public_key_algorithm=c.get("public_key_algorithm"),
                signature_algorithm=c.get("signature_algorithm"),
                certificate_chain=list(c.get("certificate_chain") or []),
                ocsp=c.get("ocsp"),
                hsts=c.get("hsts"),
                transparency_logged=True,
                raw=c,
            )
        )
    return CertificateIntelligence(certificates=details, tls_observed=bool(details))


def _subdomains(related: list[str], root: Optional[str], certs: list[dict[str, Any]]) -> SubdomainIntelligence:
    discovered = sorted({d.lower().lstrip("*.") for d in related if d})
    wildcard = any(bool(c.get("wildcard")) for c in certs) or any(
        str(c.get("common_name") or "").startswith("*.") for c in certs
    )
    dupes = {}
    seen = set()
    for d in discovered:
        if d in seen:
            dupes[d] = dupes.get(d, 1) + 1
        seen.add(d)
    return SubdomainIntelligence(
        discovered_subdomains=discovered,
        discovery_source=["certificate_transparency", "related_domains"],
        discovery_timestamp=datetime.now(timezone.utc),
        wildcard_detection=wildcard,
        duplicate_detection={"duplicates": dupes, "unique_count": len(discovered)},
    )


def _infrastructure(ips_v4: list[str], ips_v6: list[str], asn: list[dict[str, Any]], dns: list[dict[str, Any]]) -> InfrastructureIntelligence:
    ptr_map = {
        str(r.get("name") or ""): str(r.get("value") or "")
        for r in dns
        if r.get("type") == "PTR"
    }
    asn_by_match: dict[str, dict[str, Any]] = {}
    for a in asn:
        for pref in a.get("cidr_blocks") or a.get("ip_ranges") or []:
            asn_by_match[str(pref)] = a
        if a.get("matched_prefix"):
            asn_by_match[str(a["matched_prefix"])] = a

    rows: list[InfrastructureIpEnrichment] = []
    for ip in ips_v4 + ips_v6:
        matched = None
        for a in asn:
            if a.get("matched_prefix") or True:
                matched = a
                break
        rows.append(
            InfrastructureIpEnrichment(
                ip=ip,
                asn=(matched or {}).get("asn"),
                isp=(matched or {}).get("name"),
                hosting_provider=(matched or {}).get("owner") or (matched or {}).get("name"),
                organization=(matched or {}).get("owner") or (matched or {}).get("name"),
                country=(matched or {}).get("country"),
                region=None,
                city=None,
                latitude=None,
                longitude=None,
                reverse_dns=ptr_map.get(ip),
            )
        )
    return InfrastructureIntelligence(ips=rows)


def _relationships(
    *,
    asset_id: UUID,
    root: Optional[str],
    fqdn: Optional[str],
    ips: list[str],
    asn: list[dict[str, Any]],
    cloud: CloudIntelligence,
    certs: CertificateIntelligence,
    org_name: Optional[str],
    subdomains: list[str],
) -> AssetRelationships:
    nodes: list[dict[str, Any]] = []
    edges: list[RelationshipEdge] = []

    def add_node(nid: str, ntype: str, label: str, **extra: Any) -> None:
        nodes.append({"id": nid, "type": ntype, "label": label, **extra})

    root_id = f"domain:{root or fqdn or 'unknown'}"
    add_node(root_id, "domain", root or fqdn or "unknown")
    if org_name:
        org_id = f"org:{org_name}"
        add_node(org_id, "organization", org_name)
        edges.append(
            RelationshipEdge(
                source_id=root_id,
                source_type="domain",
                target_id=org_id,
                target_type="organization",
                relation="owned_by",
            )
        )

    for sub in subdomains[:100]:
        sid = f"subdomain:{sub}"
        add_node(sid, "subdomain", sub)
        edges.append(
            RelationshipEdge(
                source_id=root_id,
                source_type="domain",
                target_id=sid,
                target_type="subdomain",
                relation="has_subdomain",
            )
        )

    for ip in ips:
        iid = f"ip:{ip}"
        add_node(iid, "ip", ip)
        edges.append(
            RelationshipEdge(
                source_id=root_id,
                source_type="domain",
                target_id=iid,
                target_type="ip",
                relation="resolves_to",
            )
        )

    for a in asn:
        aid = f"asn:{a.get('asn')}"
        add_node(aid, "asn", str(a.get("name") or a.get("asn")))
        for ip in ips[:5]:
            edges.append(
                RelationshipEdge(
                    source_id=f"ip:{ip}",
                    source_type="ip",
                    target_id=aid,
                    target_type="asn",
                    relation="announced_by",
                )
            )

    for det in cloud.detections:
        cid = f"cloud:{det.provider}:{det.service}"
        add_node(cid, "cloud_provider", f"{det.provider}/{det.service}")
        edges.append(
            RelationshipEdge(
                source_id=root_id,
                source_type="domain",
                target_id=cid,
                target_type="cloud_provider",
                relation="hosted_on",
                confidence=det.confidence,
                evidence=det.evidence,
            )
        )

    for cert in certs.certificates[:20]:
        cid = f"cert:{cert.subject or cert.issuer or uuid4()}"
        add_node(cid, "certificate", cert.subject or "certificate")
        edges.append(
            RelationshipEdge(
                source_id=root_id,
                source_type="domain",
                target_id=cid,
                target_type="certificate",
                relation="secured_by",
            )
        )

    add_node(f"asset:{asset_id}", "asset", str(asset_id))
    return AssetRelationships(nodes=nodes, edges=edges)


def _confidence(
    *,
    legacy_score: float,
    merged: dict[str, Any],
    diagnostics: list[AdapterDiagnostic],
    email: EmailSecurity,
    cloud: CloudIntelligence,
    dns_intel: DnsIntelligence,
) -> Confidence:
    components = {
        "whois": 0.2 if merged.get("whois") else 0.0,
        "dns": min(0.25, 0.05 * max(1, len(merged.get("dns") or []) // 2)) if merged.get("dns") else 0.0,
        "certificates": min(0.2, 0.02 * len(merged.get("certificates") or [])) if merged.get("certificates") else 0.0,
        "asn": 0.15 if merged.get("asn") else 0.0,
        "cloud": 0.1 if cloud.detections else 0.0,
        "email_security": email.email_security_score * 0.1,
        "organization": 0.1 if (merged.get("organization") or {}).get("name") else 0.0,
    }
    missing = []
    if not merged.get("whois"):
        missing.append("whois")
    if not dns_intel.A and not dns_intel.AAAA:
        missing.append("dns_a_aaaa")
    if not merged.get("certificates"):
        missing.append("certificates")
    if not merged.get("asn"):
        missing.append("asn")
    if email.missing_configurations:
        missing.extend([f"email:{m}" for m in email.missing_configurations])

    failed = [d.adapter for d in diagnostics if d.status in {"failed", "error"}]
    reasoning = [
        f"{k} contributed {v:.3f}" for k, v in components.items() if v > 0
    ]
    overall = round(min(1.0, sum(components.values())), 3)
    # Prefer recomputed overall; keep close to legacy
    if legacy_score and abs(legacy_score - overall) < 0.15:
        overall = round(max(overall, legacy_score), 3)
    return Confidence(
        overall=overall,
        component_scores=components,
        reasoning=reasoning,
        missing_data=missing,
        failed_adapters=failed,
    )


def _recommendations(
    *,
    kind: TargetKind,
    email: EmailSecurity,
    cloud: CloudIntelligence,
    subdomains: SubdomainIntelligence,
    dns_intel: DnsIntelligence,
) -> PipelineRecommendations:
    recs: list[PipelineRecommendation] = []
    if kind == TargetKind.DOMAIN:
        recs.append(
            PipelineRecommendation(
                action="Run Subdomain Enumeration",
                priority="high",
                rationale="Expand attack surface from CT and DNS related names",
                target_stage="infrastructure_discovery",
                consumes=["subdomain_intelligence", "dns_intelligence"],
            )
        )
    if dns_intel.A or dns_intel.AAAA:
        recs.append(
            PipelineRecommendation(
                action="Run Port Scan",
                priority="high",
                rationale="Resolved IPs available for infrastructure discovery",
                target_stage="port_scanner",
                consumes=["asset.ip_addresses", "infrastructure"],
            )
        )
        recs.append(
            PipelineRecommendation(
                action="Run HTTP Fingerprinting",
                priority="medium",
                rationale="Web services likely present on resolved hosts",
                target_stage="fingerprinting",
                consumes=["asset", "technology_hints"],
            )
        )
        recs.append(
            PipelineRecommendation(
                action="Run TLS Scan",
                priority="medium",
                rationale="Validate live TLS configuration beyond CT data",
                target_stage="fingerprinting",
                consumes=["certificate_intelligence"],
            )
        )
        recs.append(
            PipelineRecommendation(
                action="Run Screenshot Collection",
                priority="low",
                rationale="Capture visual evidence for reporting",
                target_stage="fingerprinting",
                consumes=["asset.fqdn"],
            )
        )
    recs.append(
        PipelineRecommendation(
            action="Run Vulnerability Scan",
            priority="medium",
            rationale="Deferred until ports/services are known",
            target_stage="vulnerability",
            consumes=["port_scan_results"],
        )
    )
    recs.append(
        PipelineRecommendation(
            action="Run Threat Intelligence",
            priority="medium",
            rationale="Correlate domains/IPs with threat feeds",
            target_stage="threat_intelligence",
            consumes=["asset", "passive_osint", "related_domains"],
        )
    )
    if email.missing_configurations:
        recs.append(
            PipelineRecommendation(
                action="Review Email Security Configuration",
                priority="high",
                rationale=f"Missing: {', '.join(email.missing_configurations)}",
                target_stage="risk_engine",
                consumes=["email_security"],
            )
        )
    if any(d.category in {"cdn", "waf"} for d in cloud.detections):
        recs.append(
            PipelineRecommendation(
                action="Enumerate CDN/WAF edge configuration",
                priority="low",
                rationale="CDN/WAF fingerprints detected passively",
                target_stage="infrastructure_discovery",
                consumes=["cloud_intelligence"],
            )
        )
    if subdomains.wildcard_detection:
        recs.append(
            PipelineRecommendation(
                action="Validate wildcard DNS carefully",
                priority="medium",
                rationale="Wildcard certificates/domains detected — avoid false positives",
                target_stage="infrastructure_discovery",
                consumes=["subdomain_intelligence"],
            )
        )
    return PipelineRecommendations(recommendations=recs)


def _security_hints(
    tech: TechnologyHints, cloud: CloudIntelligence, email: EmailSecurity
) -> SecurityIntelligenceHints:
    hints: list[SecurityHint] = []
    for t in tech.hints:
        hints.append(
            SecurityHint(
                hint=f"Likely {t.name}",
                confidence=t.confidence,
                evidence=t.evidence,
                category="technology",
            )
        )
    for d in cloud.detections:
        if d.category in {"cdn", "waf"}:
            hints.append(
                SecurityHint(
                    hint=f"Possible {d.provider} {d.service}",
                    confidence=d.confidence,
                    evidence=d.evidence,
                    category=d.category,
                )
            )
        else:
            hints.append(
                SecurityHint(
                    hint=f"Likely {d.provider}",
                    confidence=d.confidence,
                    evidence=d.evidence,
                    category="cloud",
                )
            )
    if email.mail_provider:
        hints.append(
            SecurityHint(
                hint=f"Likely {email.mail_provider}",
                confidence=0.8,
                evidence=email.mx[:3],
                category="email",
            )
        )
    if any(d.service and "CloudFront" in d.service for d in cloud.detections):
        hints.append(
            SecurityHint(
                hint="Possible CloudFront",
                confidence=0.85,
                evidence=["cloudfront"],
                category="cdn",
            )
        )
    return SecurityIntelligenceHints(hints=hints)


def _passive_osint(meta: dict[str, Any], settings_keys: dict[str, bool]) -> PassiveOsint:
    providers_meta = ((meta.get("adapters") or {}).get("passive_osint") or {}).get("providers") or {}
    # Also accept nested structure from adapter
    if not providers_meta and isinstance(meta.get("passive_osint"), dict):
        providers_meta = meta["passive_osint"].get("providers") or {}

    wanted = [
        "shodan",
        "censys",
        "urlscan",
        "threatfox",
        "virustotal",
        "securitytrails",
        "fofa",
        "binaryedge",
    ]
    results: list[PassiveOsintProviderResult] = []
    for name in wanted:
        raw = providers_meta.get(name)
        if isinstance(raw, dict):
            enabled = bool(raw.get("enabled"))
            data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
            results.append(
                PassiveOsintProviderResult(
                    provider=name,
                    enabled=enabled,
                    status="ok" if enabled and data else ("skipped" if not enabled else "empty"),
                    reason=raw.get("reason"),
                    records_found=len(data) if isinstance(data, dict) else 0,
                    data=data or {},
                )
            )
        else:
            results.append(
                PassiveOsintProviderResult(
                    provider=name,
                    enabled=False,
                    status="skipped",
                    reason="missing_api_key_or_not_configured",
                    records_found=0,
                )
            )
    return PassiveOsint(providers=results)


def _diagnostics(meta: dict[str, Any], timings: dict[str, float]) -> AdapterDiagnostics:
    adapters_meta = (meta.get("adapters") or {})
    rows: list[AdapterDiagnostic] = []
    for name, info in adapters_meta.items():
        info = info if isinstance(info, dict) else {"raw": info}
        err = info.get("error")
        status = "failed" if err else ("skipped" if info.get("skipped") else "ok")
        records = (
            info.get("count")
            or info.get("records_found")
            or (1 if status == "ok" else 0)
        )
        rows.append(
            AdapterDiagnostic(
                adapter=str(name),
                execution_time_ms=float(timings.get(name, info.get("execution_time_ms") or 0)),
                status=status,
                errors=[str(err)] if err else [],
                warnings=list(info.get("warnings") or []),
                retry_count=int(info.get("retry_count") or 0),
                records_found=int(records or 0),
                cache_status=str(info.get("cache_status") or "miss"),
            )
        )
    return AdapterDiagnostics(adapters=rows)


def _quality(
    confidence: Confidence,
    diagnostics: AdapterDiagnostics,
    email: EmailSecurity,
    subdomains: SubdomainIntelligence,
    dns_intel: DnsIntelligence,
) -> QualityMetrics:
    total = max(1, len(diagnostics.adapters))
    ok = sum(1 for a in diagnostics.adapters if a.status == "ok")
    success_rate = round(ok / total, 3)
    discovery = min(1.0, len(subdomains.discovered_subdomains) / 20) if subdomains.discovered_subdomains else (
        0.3 if dns_intel.A or dns_intel.AAAA else 0.0
    )
    enrichment = round(
        (
            (1 if dns_intel.A or dns_intel.AAAA else 0)
            + (1 if confidence.component_scores.get("whois") else 0)
            + (1 if confidence.component_scores.get("certificates") else 0)
            + (1 if confidence.component_scores.get("asn") else 0)
            + (1 if confidence.component_scores.get("cloud") else 0)
            + (1 if email.spf_present or email.dmarc_present else 0)
        )
        / 6,
        3,
    )
    coverage = round((discovery + enrichment + confidence.overall) / 3, 3)
    return QualityMetrics(
        coverage_score=coverage,
        discovery_score=round(discovery, 3),
        enrichment_score=enrichment,
        confidence_score=confidence.overall,
        adapter_success_rate=success_rate,
        missing_information=list(confidence.missing_data),
    )


def assemble_asset_intelligence(
    *,
    target: TargetInput,
    merged: dict[str, Any],
    legacy_confidence: float,
    job_id: Optional[UUID] = None,
    started_at: Optional[datetime] = None,
    completed_at: Optional[datetime] = None,
    timings: Optional[dict[str, float]] = None,
    cache_hit: bool = False,
) -> AssetIntelligenceObject:
    started = started_at or datetime.now(timezone.utc)
    completed = completed_at or datetime.now(timezone.utc)
    exec_ms = max(0.0, (completed - started).total_seconds() * 1000)

    dns_records = list(merged.get("dns") or [])
    whois = dict(merged.get("whois") or {})
    asn = list(merged.get("asn") or [])
    certs = list(merged.get("certificates") or [])
    related = list(merged.get("related_domains") or [])
    legacy_cloud = list(merged.get("cloud") or [])
    org = dict(merged.get("organization") or {})
    meta = dict(merged.get("metadata") or {})

    dnssec = ((meta.get("adapters") or {}).get("dns") or {}).get("dnssec") or {}
    dns_intel = _group_dns(dns_records, dnssec if isinstance(dnssec, dict) else {})
    email = _email_security(dns_records)
    tech = _tech_hints(dns_records, whois, related)
    cloud = _cloud_enriched(dns_records, whois, asn, legacy_cloud)
    cert_intel = _certs_enriched(certs)
    root = _root_domain(target.value, target.kind)
    fqdn = target.value.strip(".").lower() if target.kind == TargetKind.DOMAIN else None
    v4, v6 = _ips_from_dns(dns_records)
    if target.kind == TargetKind.IP:
        if ":" in target.value:
            v6 = [target.value]
        else:
            v4 = [target.value]
    sub = _subdomains(related, root, certs)
    infra = _infrastructure(v4, v6, asn, dns_records)
    asset_id = uuid4()
    asset = AssetInformation(
        asset_id=asset_id,
        asset_type=target.kind.value,
        root_domain=root,
        fqdn=fqdn,
        ip_addresses=v4,
        ipv6_addresses=v6,
        reverse_dns=[i.reverse_dns for i in infra.ips if i.reverse_dns],
        asset_tags=["passive_intel", "pipeline_stage:target_intelligence"],
        asset_owner=org.get("name") or target.organization_name,
        environment=None,
        business_unit=None,
    )
    rel = _relationships(
        asset_id=asset_id,
        root=root,
        fqdn=fqdn,
        ips=v4 + v6,
        asn=asn,
        cloud=cloud,
        certs=cert_intel,
        org_name=org.get("name") or target.organization_name,
        subdomains=sub.discovered_subdomains,
    )
    diagnostics = _diagnostics(meta, timings or {})
    if cache_hit:
        diagnostics.adapters.append(
            AdapterDiagnostic(
                adapter="cache",
                status="ok",
                cache_status="hit",
                records_found=1,
            )
        )
    confidence = _confidence(
        legacy_score=legacy_confidence,
        merged=merged,
        diagnostics=diagnostics.adapters,
        email=email,
        cloud=cloud,
        dns_intel=dns_intel,
    )
    recs = _recommendations(
        kind=target.kind,
        email=email,
        cloud=cloud,
        subdomains=sub,
        dns_intel=dns_intel,
    )
    security = _security_hints(tech, cloud, email)
    quality = _quality(confidence, diagnostics, email, sub, dns_intel)
    osint = _passive_osint(meta, {})

    # Legacy cloud list remains populated for BC
    legacy_cloud_out = [
        {
            "provider": d.provider,
            "service": d.service,
            "confidence": d.confidence,
            "evidence": d.evidence,
            "category": d.category,
        }
        for d in cloud.detections
    ] or legacy_cloud

    scan_meta = ScanMetadata(
        scan_id=job_id or uuid4(),
        parent_scan_id=None,
        pipeline_stage="target_intelligence",
        scan_status="completed",
        started_at=started,
        completed_at=completed,
        execution_time=exec_ms,
        workflow_version=WORKFLOW_VERSION,
        tool_versions={"sentinel_target_intelligence": WORKFLOW_VERSION},
        adapter_versions=ADAPTER_VERSIONS,
    )

    return AssetIntelligenceObject(
        target=merged.get("target") or {
            "value": target.value,
            "kind": target.kind.value,
            "organization_name": target.organization_name,
        },
        organization=org,
        whois=whois,
        asn=asn,
        dns=dns_records,
        certificates=certs,
        cloud=legacy_cloud_out,
        related_domains=related,
        metadata={
            **meta,
            "schema_version": "2.0.0",
            "object_type": "asset_intelligence",
            "cache_hit": cache_hit,
        },
        confidence_score=confidence.overall,
        scan_metadata=scan_meta,
        asset=asset,
        subdomain_intelligence=sub,
        infrastructure=infra,
        cloud_intelligence=cloud,
        certificate_intelligence=cert_intel,
        technology_hints=tech,
        email_security=email,
        passive_osint=osint,
        dns_intelligence=dns_intel,
        relationships=rel,
        confidence=confidence,
        pipeline_recommendations=recs,
        quality_metrics=quality,
        adapter_diagnostics=diagnostics,
        security_hints=security,
    )
