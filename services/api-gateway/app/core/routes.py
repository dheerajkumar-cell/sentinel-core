"""Upstream route table for the API gateway."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel_common.config import Settings


@dataclass(frozen=True)
class UpstreamRoute:
    name: str
    prefix: str
    base_url: str
    description: str


# Default table used for documentation / fallback
ROUTE_TABLE: list[dict[str, str]] = [
    {
        "name": "auth",
        "prefix": "/api/v1/auth",
        "env": "auth_service_url",
        "description": "Authentication and user management",
    },
    {
        "name": "scans",
        "prefix": "/api/v1/scans",
        "env": "scan_service_url",
        "description": "Scan orchestration API (upstream stub)",
    },
    {
        "name": "dashboard",
        "prefix": "/api/v1/dashboard",
        "env": "dashboard_service_url",
        "description": "Dashboard and analytics API (upstream stub)",
    },
    {
        "name": "schedules",
        "prefix": "/api/v1/schedules",
        "env": "schedule_service_url",
        "description": "Scheduling API (upstream stub)",
    },
    {
        "name": "notifications",
        "prefix": "/api/v1/notifications",
        "env": "notification_service_url",
        "description": "Notifications API (upstream stub)",
    },
    {
        "name": "intelligence",
        "prefix": "/api/v1/intelligence",
        "env": "intelligence_service_url",
        "description": "Target Intelligence API (Asset Discovery Stage 1)",
    },
    {
        "name": "discovery",
        "prefix": "/api/v1/discovery",
        "env": "discovery_service_url",
        "description": "Asset Discovery Engine (external attack surface discovery)",
    },
    {
        "name": "classification",
        "prefix": "/api/v1/classification",
        "env": "classification_service_url",
        "description": "Asset Classification Engine (passive DNS/IP enrichment)",
    },
    {
        "name": "infrastructure",
        "prefix": "/api/v1/infrastructure",
        "env": "infrastructure_service_url",
        "description": "Infrastructure Discovery Engine (ports/services/tech — no vuln scan)",
    },
    {
        "name": "web-enum",
        "prefix": "/api/v1/web-enum",
        "env": "web_enum_service_url",
        "description": "Web Enumeration Engine (live HTTP probe + path discovery)",
    },
    {
        "name": "vulnerability",
        "prefix": "/api/v1/vulnerability",
        "env": "vulnerability_service_url",
        "description": "Vulnerability Intelligence Engine (Nuclei/Nikto/ZAP/testssl/sslscan/Nmap NSE + secrets)",
    },
]


def build_route_table(settings: Settings) -> list[UpstreamRoute]:
    """Map prefixes to configured upstream base URLs."""
    url_by_attr = {
        "auth_service_url": settings.auth_service_url,
        "scan_service_url": settings.scan_service_url,
        "dashboard_service_url": settings.dashboard_service_url,
        "schedule_service_url": settings.schedule_service_url,
        "notification_service_url": settings.notification_service_url,
        "intelligence_service_url": settings.intelligence_service_url,
        "discovery_service_url": settings.discovery_service_url,
        "classification_service_url": settings.classification_service_url,
        "infrastructure_service_url": settings.infrastructure_service_url,
        "web_enum_service_url": settings.web_enum_service_url,
        "vulnerability_service_url": settings.vulnerability_service_url,
    }
    routes: list[UpstreamRoute] = []
    for entry in ROUTE_TABLE:
        routes.append(
            UpstreamRoute(
                name=entry["name"],
                prefix=entry["prefix"],
                base_url=url_by_attr[entry["env"]].rstrip("/"),
                description=entry["description"],
            )
        )
    return routes
