"""Asset Discovery Engine settings."""

from functools import lru_cache

from pydantic import Field
from sentinel_common.config import Settings as BaseSettings


class Settings(BaseSettings):
    service_name: str = Field(default="asset-discovery", alias="SERVICE_NAME")
    service_port: int = Field(default=8007, alias="SERVICE_PORT")

    crt_sh_base_url: str = Field(default="https://crt.sh", validation_alias="CRT_SH_BASE_URL")
    bgpview_base_url: str = Field(
        default="https://api.bgpview.io", validation_alias="BGPVIEW_BASE_URL"
    )
    chaos_base_url: str = Field(
        default="https://dns.projectdiscovery.io", validation_alias="CHAOS_BASE_URL"
    )
    securitytrails_base_url: str = Field(
        default="https://api.securitytrails.com/v1",
        validation_alias="SECURITYTRAILS_BASE_URL",
    )
    otx_base_url: str = Field(
        default="https://otx.alienvault.com/api/v1", validation_alias="OTX_BASE_URL"
    )
    urlscan_base_url: str = Field(
        default="https://urlscan.io/api/v1", validation_alias="URLSCAN_BASE_URL"
    )
    common_crawl_index_url: str = Field(
        default="https://index.commoncrawl.org/CC-MAIN-2024-10-index",
        validation_alias="COMMON_CRAWL_INDEX_URL",
    )
    rapiddns_base_url: str = Field(
        default="https://rapiddns.io", validation_alias="RAPIDDNS_BASE_URL"
    )

    securitytrails_api_key: str = Field(default="", validation_alias="SECURITYTRAILS_API_KEY")
    chaos_api_key: str = Field(default="", validation_alias="CHAOS_API_KEY")
    otx_api_key: str = Field(default="", validation_alias="OTX_API_KEY")
    urlscan_api_key: str = Field(default="", validation_alias="URLSCAN_API_KEY")

    http_timeout_seconds: float = Field(default=20.0, validation_alias="AD_HTTP_TIMEOUT_SECONDS")
    http_max_retries: int = Field(default=2, validation_alias="AD_HTTP_MAX_RETRIES")
    cache_ttl_seconds: int = Field(default=3600, validation_alias="AD_CACHE_TTL_SECONDS")
    rate_limit_per_minute: int = Field(default=20, validation_alias="AD_RATE_LIMIT_PER_MINUTE")
    worker_concurrency: int = Field(default=4, validation_alias="AD_WORKER_CONCURRENCY")
    plugin_timeout_seconds: float = Field(default=90.0, validation_alias="AD_PLUGIN_TIMEOUT_SECONDS")
    max_assets_per_scan: int = Field(default=5000, validation_alias="AD_MAX_ASSETS_PER_SCAN")
    dns_brute_enabled: bool = Field(default=True, validation_alias="AD_DNS_BRUTE_ENABLED")
    dns_brute_wordlist: str = Field(
        default="data/wordlists/subdomains-small.txt",
        validation_alias="AD_DNS_BRUTE_WORDLIST",
    )
    binary_plugin_enabled: bool = Field(default=True, validation_alias="AD_BINARY_PLUGINS_ENABLED")


@lru_cache
def get_settings() -> Settings:
    return Settings()
