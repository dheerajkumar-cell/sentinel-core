"""Prometheus HTTP metrics middleware."""

from __future__ import annotations

import time
from typing import Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp

from sentinel_common.metrics import observe_request

_SKIP_PATHS = frozenset(
    {"/metrics", "/health", "/health/live", "/health/ready", "/favicon.ico"}
)


class MetricsMiddleware(BaseHTTPMiddleware):
    """Record request count and latency for Prometheus."""

    def __init__(self, app: ASGIApp, service_name: str = "sentinel-service"):
        super().__init__(app)
        self.service_name = service_name

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Response]
    ) -> Response:
        path = request.url.path
        if path in _SKIP_PATHS or path.startswith("/metrics"):
            return await call_next(request)

        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            duration = time.perf_counter() - start
            # Prefer route template when available to avoid high-cardinality labels
            endpoint = path
            route = request.scope.get("route")
            if route is not None and getattr(route, "path", None):
                endpoint = route.path
            observe_request(
                service=self.service_name,
                method=request.method,
                endpoint=endpoint,
                status_code=status_code,
                duration_seconds=duration,
            )
