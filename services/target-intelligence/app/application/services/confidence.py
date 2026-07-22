"""Confidence scoring for assembled profiles."""

from __future__ import annotations

from typing import Any


def score_profile(parts: dict[str, Any]) -> float:
    score = 0.0
    if parts.get("whois"):
        score += 0.2
    if parts.get("dns"):
        score += min(0.25, 0.05 * max(1, len(parts["dns"]) // 2))
    if parts.get("certificates"):
        score += min(0.2, 0.02 * len(parts["certificates"]))
    if parts.get("asn"):
        score += 0.15
    if parts.get("cloud"):
        score += 0.1
    if parts.get("related_domains"):
        score += min(0.1, 0.01 * len(parts["related_domains"]))
    org = parts.get("organization") or {}
    if org.get("name"):
        score += 0.1
    return round(min(1.0, score), 3)
