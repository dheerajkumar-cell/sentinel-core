"""API Gateway entrypoint — reverse proxy for Sentinel Core services."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from sentinel_common.config import get_settings
from sentinel_common.fastapi_app import create_app
from sentinel_common.health import health_payload
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import close_redis, init_redis

from app.core.routes import UpstreamRoute, build_route_table
from app.infrastructure.proxy import proxy_request
from app.presentation.gateway import router as gateway_router

logger = get_logger(__name__)
SERVICE_NAME = "api-gateway"


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    init_redis(settings)
    timeout = httpx.Timeout(120.0, connect=5.0)
    app.state.http_client = httpx.AsyncClient(timeout=timeout, follow_redirects=False)
    app.state.route_table = build_route_table(settings)
    logger.info(
        "gateway_ready",
        routes=[r.prefix for r in app.state.route_table],
    )
    yield
    await app.state.http_client.aclose()
    await close_redis()
    logger.info("gateway_shutdown")


def build_app() -> FastAPI:
    settings = get_settings()
    # Gateway has no Postgres; health is customized below
    app = create_app(
        service_name=SERVICE_NAME,
        title="Sentinel API Gateway",
        version="0.1.0",
        settings=settings,
        enable_health=False,
        check_postgres=False,
        check_redis=True,
    )
    app.router.lifespan_context = _lifespan
    app.include_router(gateway_router)

    @app.get("/health/live")
    async def liveness() -> dict[str, str]:
        return {"status": "alive", "service": SERVICE_NAME}

    async def _upstream_readiness(request: Request) -> JSONResponse:
        from sentinel_common.redis_client import check_redis

        deps = []
        redis_ok = await check_redis()
        deps.append({"name": "redis", "healthy": redis_ok})

        client: httpx.AsyncClient = request.app.state.http_client
        routes: list[UpstreamRoute] = request.app.state.route_table
        for route in routes:
            healthy = False
            detail = None
            try:
                resp = await client.get(f"{route.base_url.rstrip('/')}/health/live")
                healthy = resp.status_code < 500
                if not healthy:
                    detail = f"status={resp.status_code}"
            except Exception as exc:
                detail = str(exc)
            deps.append(
                {
                    "name": f"upstream:{route.name}",
                    "healthy": healthy,
                    "detail": detail,
                    "url": route.base_url,
                }
            )

        payload = health_payload(SERVICE_NAME, deps)
        code = 200 if payload["status"] == "healthy" else 503
        return JSONResponse(content=payload, status_code=code)

    @app.get("/health")
    async def health(request: Request) -> JSONResponse:
        return await _upstream_readiness(request)

    @app.get("/health/ready")
    async def readiness(request: Request) -> JSONResponse:
        return await _upstream_readiness(request)

    @app.api_route(
        "/api/v1/{service}/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    @app.api_route(
        "/api/v1/{service}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    async def reverse_proxy(
        service: str,
        request: Request,
        path: str = "",
    ) -> Response:
        table: list[UpstreamRoute] = request.app.state.route_table
        prefix = f"/api/v1/{service}"
        match = next((r for r in table if r.prefix == prefix), None)
        if match is None:
            return JSONResponse(
                status_code=404,
                content={
                    "detail": f"No upstream registered for {prefix}",
                    "known_routes": [r.prefix for r in table],
                },
            )

        upstream_path = f"{prefix}/{path}" if path else prefix
        client: httpx.AsyncClient = request.app.state.http_client
        return await proxy_request(
            client=client,
            request=request,
            upstream_base=match.base_url,
            upstream_path=upstream_path,
        )

    return app


app = build_app()
