"""Scheduler settings."""

from functools import lru_cache

from pydantic import Field
from sentinel_common.config import Settings as BaseSettings


class Settings(BaseSettings):
    service_name: str = Field(default="scheduler", alias="SERVICE_NAME")
    service_port: int = Field(default=8004, alias="SERVICE_PORT")
    schedule_tick_seconds: int = Field(default=30, alias="SCHEDULE_TICK_SECONDS")


@lru_cache
def get_settings() -> Settings:
    return Settings()
