"""Normalize target inputs so domain-like values are not under-scanned."""

from __future__ import annotations

import ipaddress
import re

from app.domain.entities.profile import TargetInput, TargetKind

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$",
    re.IGNORECASE,
)
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


def looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def looks_like_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value.strip(), strict=False)
        return "/" in value
    except ValueError:
        return False


def looks_like_domain(value: str) -> bool:
    v = value.strip().rstrip(".").lower()
    if not v or " " in v or "/" in v:
        return False
    if looks_like_ip(v):
        return False
    return bool(_DOMAIN_RE.match(v))


def looks_like_asn(value: str) -> bool:
    return bool(_ASN_RE.match(value.strip()))


def normalize_target_input(target: TargetInput) -> TargetInput:
    """Coerce mis-tagged inputs so passive adapters actually run.

    Common UI mistake: kind=organization with value=example.com → DNS/WHOIS/CT
    would all skip and the job ends ``partial`` with an empty profile.
    """
    raw = target.value.strip()
    kind = target.kind
    org_name = target.organization_name

    if kind == TargetKind.ORGANIZATION and looks_like_domain(raw):
        return TargetInput(
            value=raw.rstrip(".").lower(),
            kind=TargetKind.DOMAIN,
            organization_name=org_name or None,
        )

    if kind == TargetKind.DOMAIN and looks_like_ip(raw):
        return TargetInput(value=raw, kind=TargetKind.IP, organization_name=org_name)

    if kind == TargetKind.DOMAIN and looks_like_cidr(raw):
        return TargetInput(value=raw, kind=TargetKind.CIDR, organization_name=org_name)

    if kind == TargetKind.ORGANIZATION and looks_like_asn(raw):
        m = _ASN_RE.match(raw)
        assert m is not None
        return TargetInput(value=m.group(1), kind=TargetKind.ASN, organization_name=org_name)

    if kind == TargetKind.ASN and looks_like_asn(raw):
        m = _ASN_RE.match(raw)
        assert m is not None
        return TargetInput(value=m.group(1), kind=TargetKind.ASN, organization_name=org_name)

    return TargetInput(value=raw, kind=kind, organization_name=org_name)
