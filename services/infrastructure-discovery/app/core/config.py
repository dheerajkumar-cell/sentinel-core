"""Infrastructure Discovery settings."""

from functools import lru_cache

from pydantic import Field
from sentinel_common.config import Settings as BaseSettings


class Settings(BaseSettings):
    service_name: str = Field(default="infrastructure-discovery", alias="SERVICE_NAME")
    service_port: int = Field(default=8009, alias="SERVICE_PORT")

    worker_concurrency: int = Field(default=4, validation_alias="ID_WORKER_CONCURRENCY")
    # Re-enqueue jobs left queued/running by a restart. Assumes a single
    # replica (the in-memory queue is per process).
    reclaim_on_startup: bool = Field(
        default=True, validation_alias="ID_RECLAIM_ON_STARTUP"
    )
    reclaim_max_age_seconds: int = Field(
        default=6 * 3600, ge=60, validation_alias="ID_RECLAIM_MAX_AGE_SECONDS"
    )
    asset_concurrency: int = Field(default=4, validation_alias="ID_ASSET_CONCURRENCY")
    plugin_timeout_seconds: float = Field(
        default=180.0, validation_alias="ID_PLUGIN_TIMEOUT_SECONDS"
    )
    plugin_retries: int = Field(default=2, validation_alias="ID_PLUGIN_RETRIES")
    plugin_retry_delay_seconds: float = Field(
        default=1.0, validation_alias="ID_PLUGIN_RETRY_DELAY_SECONDS"
    )
    http_timeout_seconds: float = Field(
        default=10.0, validation_alias="ID_HTTP_TIMEOUT_SECONDS"
    )
    cache_ttl_seconds: int = Field(default=3600, validation_alias="ID_CACHE_TTL_SECONDS")
    scan_rate_limit: int = Field(default=500, validation_alias="ID_SCAN_RATE_LIMIT")
    # One of: top100, top1000, full, custom (legacy "top" == top100)
    port_scan_mode: str = Field(default="top100", validation_alias="ID_PORT_SCAN_MODE")
    top_ports: int = Field(default=100, validation_alias="ID_TOP_PORTS")
    custom_ports: str = Field(default="", validation_alias="ID_CUSTOM_PORTS")
    include_internal: bool = Field(default=False, validation_alias="ID_INCLUDE_INTERNAL")
    include_dead: bool = Field(default=False, validation_alias="ID_INCLUDE_DEAD")
    screenshot_dir: str = Field(
        default="data/screenshots", validation_alias="ID_SCREENSHOT_DIR"
    )
    max_assets_per_scan: int = Field(default=200, validation_alias="ID_MAX_ASSETS_PER_SCAN")

    # Masscan-specific: packets-per-second transmit rate for its scan engine.
    masscan_rate_limit: int = Field(default=1000, validation_alias="ID_MASSCAN_RATE_LIMIT")
    # Masscan is meant to be "very fast" — cap it well below the generic
    # plugin timeout so a stuck ARP/routing lookup (common on container
    # bridge networks) doesn't stall the whole asset scan.
    masscan_timeout_seconds: float = Field(
        default=30.0, validation_alias="ID_MASSCAN_TIMEOUT_SECONDS"
    )
    # Safe, informational-only NSE scripts (banner/title/cert) — never vuln/exploit scripts.
    nmap_safe_scripts_enabled: bool = Field(
        default=False, validation_alias="ID_NMAP_SAFE_SCRIPTS_ENABLED"
    )
    whatweb_aggression: int = Field(default=3, validation_alias="ID_WHATWEB_AGGRESSION")
    whatweb_timeout_seconds: float = Field(
        default=60.0, validation_alias="ID_WHATWEB_TIMEOUT_SECONDS"
    )
    gowitness_timeout_seconds: float = Field(
        default=15.0, validation_alias="ID_GOWITNESS_TIMEOUT_SECONDS"
    )
    gowitness_threads: int = Field(default=1, validation_alias="ID_GOWITNESS_THREADS")
    gowitness_delay_seconds: int = Field(
        default=1, validation_alias="ID_GOWITNESS_DELAY_SECONDS"
    )
    gowitness_window_x: int = Field(default=1280, validation_alias="ID_GOWITNESS_WINDOW_X")
    gowitness_window_y: int = Field(default=720, validation_alias="ID_GOWITNESS_WINDOW_Y")
    gowitness_jpeg_quality: int = Field(
        default=60, validation_alias="ID_GOWITNESS_JPEG_QUALITY"
    )
    gowitness_format: str = Field(default="jpeg", validation_alias="ID_GOWITNESS_FORMAT")


    def port_count_for_mode(self) -> int:
        mode = (self.port_scan_mode or "top100").lower()
        if mode in ("top100", "top"):
            return 100
        if mode == "top1000":
            return 1000
        return self.top_ports


@lru_cache
def get_settings() -> Settings:
    return Settings()
