"""FastAPI application factory with shared middleware and endpoints."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable, Optional, Sequence

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sentinel_common.config import Settings, get_settings
from sentinel_common.health import create_health_router
from sentinel_common.logging import configure_logging, get_logger
from sentinel_common.metrics import metrics_endpoint, set_app_info
from sentinel_common.middleware.metrics_middleware import MetricsMiddleware
from sentinel_common.middleware.request_context import RequestContextMiddleware

logger = get_logger(__name__)

LifespanHook = Callable[[FastAPI], Any]


def create_app(
    *,
    service_name: str,
    title: Optional[str] = None,
    version: str = "0.1.0",
    settings: Optional[Settings] = None,
    on_startup: Optional[Sequence[LifespanHook]] = None,
    on_shutdown: Optional[Sequence[LifespanHook]] = None,
    enable_health: bool = True,
    check_postgres: bool = True,
    check_redis: bool = True,
    extra_health_checks: Optional[dict[str, Any]] = None,
) -> FastAPI:
    """Create a FastAPI app wired with logging, CORS, metrics, and health."""

    cfg = settings or get_settings()
    configure_logging(level=cfg.log_level, service_name=service_name)
    set_app_info(service_name, version)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        logger.info("service_starting", service=service_name)
        for hook in on_startup or ():
            result = hook(app)
            if hasattr(result, "__await__"):
                await result  # type: ignore[misc]
        yield
        for hook in on_shutdown or ():
            result = hook(app)
            if hasattr(result, "__await__"):
                await result  # type: ignore[misc]
        logger.info("service_stopped", service=service_name)

    app = FastAPI(
        title=title or service_name,
        version=version,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.service_name = service_name

    # Next.js `next dev` hops to 3001+ when 3000 is taken (e.g. Compose frontend).
    localhost_origin = r"https?://(localhost|127\.0\.0\.1)(:\d+)?"
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_origin_regex=localhost_origin if cfg.is_development else None,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(MetricsMiddleware, service_name=service_name)

    if enable_health:
        app.include_router(
            create_health_router(
                service_name,
                check_postgres=check_postgres,
                check_redis_flag=check_redis,
                extra_checks=extra_health_checks,
            )
        )

    app.add_api_route("/metrics", metrics_endpoint, methods=["GET"], include_in_schema=False)

    @app.get("/")
    async def root() -> dict[str, str]:
        return {"service": service_name, "version": version, "status": "ok"}

    return app
