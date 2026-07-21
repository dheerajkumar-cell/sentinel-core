"""Auth Service entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from sentinel_common.config import get_settings
from sentinel_common.database import dispose_db, init_db
from sentinel_common.fastapi_app import create_app
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import close_redis, init_redis

from app.presentation.api.auth import router as auth_router

logger = get_logger(__name__)
SERVICE_NAME = "auth-service"


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    init_db(settings)
    init_redis(settings)
    logger.info("auth_service_ready", database=settings.database_url.split("@")[-1])
    yield
    await close_redis()
    await dispose_db()
    logger.info("auth_service_shutdown")


def build_app() -> FastAPI:
    settings = get_settings()
    app = create_app(
        service_name=SERVICE_NAME,
        title="Sentinel Auth Service",
        version="0.1.0",
        settings=settings,
        check_postgres=True,
        check_redis=True,
    )

    # Replace default lifespan with ours that wires DB + Redis
    app.router.lifespan_context = _lifespan
    app.include_router(auth_router, prefix="/api/v1/auth")
    return app


app = build_app()
