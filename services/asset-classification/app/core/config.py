"""Asset Classification service settings."""

from functools import lru_cache

from pydantic import Field
from sentinel_common.config import Settings as BaseSettings


class Settings(BaseSettings):
    service_name: str = Field(default="asset-classification", alias="SERVICE_NAME")
    service_port: int = Field(default=8008, alias="SERVICE_PORT")

    http_timeout_seconds: float = Field(
        default=15.0, validation_alias="AC_HTTP_TIMEOUT_SECONDS"
    )
    cache_ttl_seconds: int = Field(default=3600, validation_alias="AC_CACHE_TTL_SECONDS")
    worker_concurrency: int = Field(default=4, validation_alias="AC_WORKER_CONCURRENCY")
    dns_lookup_enabled: bool = Field(
        default=True, validation_alias="AC_DNS_LOOKUP_ENABLED"
    )
    dns_timeout_seconds: float = Field(
        default=3.0, validation_alias="AC_DNS_TIMEOUT_SECONDS"
    )
    # In-flight DNS queries across the whole enrichment pass.
    dns_concurrency: int = Field(default=32, ge=1, validation_alias="AC_DNS_CONCURRENCY")
    # Hard ceiling for the enrichment pass; unreached hosts are classified
    # from discovery data alone.
    dns_max_seconds: float = Field(
        default=45.0, ge=1.0, validation_alias="AC_DNS_MAX_SECONDS"
    )
    # Re-enqueue jobs left queued/running by a restart. Assumes a single
    # replica (the in-memory queue is per process); turn off when running
    # several replicas of this service.
    reclaim_on_startup: bool = Field(
        default=True, validation_alias="AC_RECLAIM_ON_STARTUP"
    )
    reclaim_max_age_seconds: int = Field(
        default=6 * 3600, ge=60, validation_alias="AC_RECLAIM_MAX_AGE_SECONDS"
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
