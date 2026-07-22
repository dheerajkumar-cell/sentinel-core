"""HTTP / API discovery plugins (CT, Chaos, SecurityTrails, RapidDNS, OTX, CC, URLScan, ASN, rDNS)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional
from urllib.parse import quote

from app.core.config import Settings
from app.domain.entities.discovery import DiscoveryTarget, TargetKind
from app.infrastructure.http.client import HttpClient
from app.infrastructure.plugins.base import DiscoveryPlugin, DiscoveryResult, RawFinding
from app.infrastructure.plugins.helpers import clean_hostname, root_domain


class CrtShPlugin(DiscoveryPlugin):
    name = "crt_sh"
    version = "1.0.0"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        try:
            base = self._settings.crt_sh_base_url.rstrip("/")
            data = await self._http.get_json(
                f"{base}/",
                params={"q": f"%.{target.value}", "output": "json"},
            )
            hosts: set[str] = set()
            if isinstance(data, list):
                for row in data:
                    for field in ("name_value", "common_name"):
                        raw = row.get(field) if isinstance(row, dict) else None
                        if not raw:
                            continue
                        for part in str(raw).split("\n"):
                            host = clean_hostname(part)
                            if host and (
                                host == target.value or host.endswith("." + target.value)
                            ):
                                hosts.add(host)
            result.findings = [
                RawFinding(hostname=h, source=self.name, evidence="certificate_transparency")
                for h in sorted(hosts)
            ]
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class ChaosPlugin(DiscoveryPlugin):
    name = "chaos"
    version = "1.0.0"
    requires_api_key = True

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        if not self._settings.chaos_api_key:
            result.skipped = True
            result.skipped_reason = "missing_api_key"
            result.mark_done()
            return result
        try:
            base = self._settings.chaos_base_url.rstrip("/")
            data = await self._http.get_json(
                f"{base}/dns/{target.value}/subdomains",
                headers={"Authorization": self._settings.chaos_api_key},
            )
            subs = data.get("subdomains") if isinstance(data, dict) else []
            hosts = set()
            for s in subs or []:
                host = clean_hostname(f"{s}.{target.value}" if "." not in str(s) else str(s))
                if host:
                    hosts.add(host)
            result.findings = [RawFinding(hostname=h, source=self.name) for h in sorted(hosts)]
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class SecurityTrailsPlugin(DiscoveryPlugin):
    name = "securitytrails"
    version = "1.0.0"
    requires_api_key = True

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        if not self._settings.securitytrails_api_key:
            result.skipped = True
            result.skipped_reason = "missing_api_key"
            result.mark_done()
            return result
        try:
            base = self._settings.securitytrails_base_url.rstrip("/")
            data = await self._http.get_json(
                f"{base}/domain/{target.value}/subdomains",
                headers={"APIKEY": self._settings.securitytrails_api_key},
            )
            subs = data.get("subdomains") if isinstance(data, dict) else []
            hosts = set()
            for s in subs or []:
                host = clean_hostname(f"{s}.{target.value}")
                if host:
                    hosts.add(host)
            result.findings = [
                RawFinding(hostname=h, source=self.name, evidence="historical_dns")
                for h in sorted(hosts)
            ]
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class RapidDnsPlugin(DiscoveryPlugin):
    name = "rapiddns"
    version = "1.0.0"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        try:
            base = self._settings.rapiddns_base_url.rstrip("/")
            html = await self._http.get_text(f"{base}/subdomain/{target.value}")
            hosts = set()
            for match in re.findall(r">([a-zA-Z0-9._-]+\." + re.escape(target.value) + r")<", html):
                host = clean_hostname(match)
                if host:
                    hosts.add(host)
            # also plain text mentions
            for match in re.findall(
                rf"([a-zA-Z0-9._-]+\.{re.escape(target.value)})", html
            ):
                host = clean_hostname(match)
                if host:
                    hosts.add(host)
            result.findings = [
                RawFinding(hostname=h, source=self.name, evidence="passive_dns")
                for h in sorted(hosts)
            ][:2000]
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class AlienVaultOtxPlugin(DiscoveryPlugin):
    name = "alienvault_otx"
    version = "1.0.0"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        try:
            base = self._settings.otx_base_url.rstrip("/")
            headers = {}
            if self._settings.otx_api_key:
                headers["X-OTX-API-KEY"] = self._settings.otx_api_key
            data = await self._http.get_json(
                f"{base}/indicators/domain/{quote(target.value)}/passive_dns",
                headers=headers or None,
            )
            hosts = set()
            for row in (data.get("passive_dns") if isinstance(data, dict) else []) or []:
                host = clean_hostname(str(row.get("hostname") or ""))
                if host and (host == target.value or host.endswith("." + target.value)):
                    hosts.add(host)
            result.findings = [
                RawFinding(hostname=h, source=self.name, evidence="otx_passive_dns")
                for h in sorted(hosts)
            ]
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class CommonCrawlPlugin(DiscoveryPlugin):
    name = "common_crawl"
    version = "1.0.0"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        try:
            index = self._settings.common_crawl_index_url
            # CDX API returns NDJSON-ish lines; request json page
            text = await self._http.get_text(
                index,
                params={
                    "url": f"*.{target.value}/*",
                    "output": "json",
                    "fl": "url",
                    "limit": "200",
                },
            )
            hosts = set()
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    import json

                    row = json.loads(line)
                    url = row[0] if isinstance(row, list) else row.get("url")
                    host = clean_hostname(str(url or ""))
                    if host and (host == target.value or host.endswith("." + target.value)):
                        hosts.add(host)
                except Exception:
                    continue
            result.findings = [
                RawFinding(hostname=h, source=self.name, evidence="common_crawl")
                for h in sorted(hosts)
            ]
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class UrlscanPlugin(DiscoveryPlugin):
    name = "urlscan"
    version = "1.0.0"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.DOMAIN:
            result.skipped = True
            result.skipped_reason = "domain_target_required"
            result.mark_done()
            return result
        try:
            base = self._settings.urlscan_base_url.rstrip("/")
            headers = {}
            if self._settings.urlscan_api_key:
                headers["API-Key"] = self._settings.urlscan_api_key
            data = await self._http.get_json(
                f"{base}/search/",
                params={"q": f"domain:{target.value}", "size": 100},
                headers=headers or None,
            )
            hosts = set()
            for row in (data.get("results") if isinstance(data, dict) else []) or []:
                page = row.get("page") or {}
                for key in ("domain", "apexDomain"):
                    host = clean_hostname(str(page.get(key) or ""))
                    if host and (host == target.value or host.endswith("." + target.value)):
                        hosts.add(host)
            result.findings = [
                RawFinding(hostname=h, source=self.name, evidence="urlscan_public")
                for h in sorted(hosts)
            ]
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class AsnEnumerationPlugin(DiscoveryPlugin):
    name = "asn_enumeration"
    version = "1.0.0"

    def __init__(self, settings: Settings, http: HttpClient) -> None:
        self._settings = settings
        self._http = http

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        asn: Optional[str] = None
        if target.kind == TargetKind.ASN:
            asn = re.sub(r"^AS", "", target.value, flags=re.I)
        elif target.kind == TargetKind.IP:
            try:
                base = self._settings.bgpview_base_url.rstrip("/")
                data = await self._http.get_json(f"{base}/ip/{target.value}")
                prefixes = (((data or {}).get("data") or {}).get("prefixes")) or []
                if prefixes:
                    asn = str((prefixes[0].get("asn") or {}).get("asn") or "")
            except Exception as exc:
                result.error = str(exc)[:500]
                result.mark_done()
                return result
        else:
            result.skipped = True
            result.skipped_reason = "asn_or_ip_target_required"
            result.mark_done()
            return result

        if not asn:
            result.error = "asn_not_resolved"
            result.mark_done()
            return result

        try:
            base = self._settings.bgpview_base_url.rstrip("/")
            data = await self._http.get_json(f"{base}/asn/{asn}/prefixes")
            ipv4 = (((data or {}).get("data") or {}).get("ipv4_prefixes")) or []
            ipv6 = (((data or {}).get("data") or {}).get("ipv6_prefixes")) or []
            cidrs = [p.get("prefix") for p in ipv4 + ipv6 if p.get("prefix")]
            result.cidrs = cidrs[:500]
            result.asns = [{"asn": int(asn), "prefixes": len(cidrs)}]
            result.metadata["asn"] = int(asn)
        except Exception as exc:
            result.error = str(exc)[:500]
        result.mark_done()
        return result


class ReverseDnsPlugin(DiscoveryPlugin):
    name = "reverse_dns"
    version = "1.0.0"

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        import dns.asyncresolver
        import dns.reversename

        result = DiscoveryResult(plugin=self.name)
        ips: list[str] = []
        if target.kind == TargetKind.IP:
            ips = [target.value]
        elif target.kind == TargetKind.CIDR:
            try:
                net = ipaddress.ip_network(target.value, strict=False)
                # Cap PTR probes for large ranges
                ips = [str(h) for h in list(net.hosts())[:64]]
            except ValueError:
                result.error = "invalid_cidr"
                result.mark_done()
                return result
        else:
            result.skipped = True
            result.skipped_reason = "ip_or_cidr_target_required"
            result.mark_done()
            return result

        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 3.0
        hosts: set[str] = set()
        for ip in ips:
            try:
                rev = dns.reversename.from_address(ip)
                ans = await resolver.resolve(rev, "PTR")
                for rr in ans:
                    host = clean_hostname(rr.to_text())
                    if host:
                        hosts.add(host)
                        rd = root_domain(host)
                        if rd:
                            result.related_domains.append(rd)
            except Exception:
                continue
        result.findings = [
            RawFinding(hostname=h, source=self.name, evidence="ptr") for h in sorted(hosts)
        ]
        result.related_domains = sorted(set(result.related_domains))
        result.mark_done()
        return result


class OrganizationSeedPlugin(DiscoveryPlugin):
    """Organization targets seed related_domains only (no active scanning)."""

    name = "organization_seed"
    version = "1.0.0"

    async def discover(self, target: DiscoveryTarget) -> DiscoveryResult:
        result = DiscoveryResult(plugin=self.name)
        if target.kind != TargetKind.ORGANIZATION:
            result.skipped = True
            result.skipped_reason = "organization_target_required"
            result.mark_done()
            return result
        # If value looks like a domain, treat as seed domain
        host = clean_hostname(target.value)
        if host and "." in host:
            result.findings = [
                RawFinding(hostname=host, source=self.name, evidence="org_seed_domain")
            ]
            result.related_domains = [root_domain(host) or host]
        else:
            result.skipped = True
            result.skipped_reason = (
                "organization_name_only_no_seed_domain; provide a root domain for discovery"
            )
        result.mark_done()
        return result
