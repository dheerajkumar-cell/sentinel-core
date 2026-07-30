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


@lru_cache
def get_settings() -> Settings:
    return Settings()
