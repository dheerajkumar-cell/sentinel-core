"""Plugin registry — constructs all discovery plugins."""

from __future__ import annotations

from app.core.config import Settings
from app.infrastructure.http.client import HttpClient
from app.infrastructure.plugins.base import DiscoveryPlugin
from app.infrastructure.plugins.binary_plugins import (
    AmassPlugin,
    AssetfinderPlugin,
    DnsBrutePlugin,
    FindomainPlugin,
    SubfinderPlugin,
)
from app.infrastructure.plugins.http_plugins import (
    AlienVaultOtxPlugin,
    AsnEnumerationPlugin,
    ChaosPlugin,
    CommonCrawlPlugin,
    CrtShPlugin,
    OrganizationSeedPlugin,
    RapidDnsPlugin,
    ReverseDnsPlugin,
    SecurityTrailsPlugin,
    UrlscanPlugin,
)


def build_plugins(settings: Settings, http: HttpClient) -> list[DiscoveryPlugin]:
    return [
        SubfinderPlugin(settings),
        AmassPlugin(settings),
        AssetfinderPlugin(settings),
        FindomainPlugin(settings),
        CrtShPlugin(settings, http),
        ChaosPlugin(settings, http),
        SecurityTrailsPlugin(settings, http),
        RapidDnsPlugin(settings, http),
        AlienVaultOtxPlugin(settings, http),
        CommonCrawlPlugin(settings, http),
        UrlscanPlugin(settings, http),
        AsnEnumerationPlugin(settings, http),
        ReverseDnsPlugin(),
        DnsBrutePlugin(settings),
        OrganizationSeedPlugin(),
    ]
