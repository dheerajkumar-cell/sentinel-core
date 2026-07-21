"""Health-check helpers for FastAPI services."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Optional

from fastapi import APIRouter, Response, status
from pydantic import BaseModel, Field

from sentinel_common.database import check_database
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import check_redis

logger = get_logger(__name__)

HealthChecker = Callable[[], Awaitable[bool]]


class DependencyStatus(BaseModel):
    name: str
    healthy: bool
    detail: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    service: str
    dependencies: list[DependencyStatus] = Field(default_factory=list)


async def _safe_check(name: str, checker: HealthChecker) -> DependencyStatus:
    try:
        ok = await checker()
        return DependencyStatus(name=name, healthy=ok)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("health_check_failed", dependency=name, error=str(exc))
        return DependencyStatus(name=name, healthy=False, detail=str(exc))


def create_health_router(
    service_name: str,
    *,
    check_postgres: bool = True,
    check_redis_flag: bool = True,
    extra_checks: Optional[dict[str, HealthChecker]] = None,
) -> APIRouter:
    """Build a router exposing GET /health and GET /health/live."""

    router = APIRouter(tags=["health"])

    @router.get("/health/live")
    async def liveness() -> dict[str, str]:
        return {"status": "alive", "service": service_name}

    async def _readiness(response: Response) -> HealthResponse:
        dependencies: list[DependencyStatus] = []

        if check_postgres:
            dependencies.append(await _safe_check("postgres", check_database))
        if check_redis_flag:
            dependencies.append(await _safe_check("redis", check_redis))

        for name, checker in (extra_checks or {}).items():
            dependencies.append(await _safe_check(name, checker))

        all_healthy = all(dep.healthy for dep in dependencies) if dependencies else True
        if not all_healthy:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

        return HealthResponse(
            status="healthy" if all_healthy else "unhealthy",
            service=service_name,
            dependencies=dependencies,
        )

    @router.get("/health", response_model=HealthResponse)
    async def health(response: Response) -> HealthResponse:
        return await _readiness(response)

    @router.get("/health/ready", response_model=HealthResponse)
    async def readiness(response: Response) -> HealthResponse:
        return await _readiness(response)

    return router


def health_payload(
    service_name: str,
    dependencies: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a plain dict health payload (for gateway-style custom checks)."""
    healthy = all(bool(d.get("healthy")) for d in dependencies) if dependencies else True
    return {
        "status": "healthy" if healthy else "unhealthy",
        "service": service_name,
        "dependencies": dependencies,
    }
