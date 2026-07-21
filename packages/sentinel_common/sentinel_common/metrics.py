"""Prometheus metrics helpers."""

from __future__ import annotations

from typing import Optional

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    multiprocess,
    REGISTRY,
)
from starlette.requests import Request
from starlette.responses import Response

# Default metric names used by middleware and services
HTTP_REQUESTS_TOTAL = Counter(
    "sentinel_http_requests_total",
    "Total HTTP requests",
    ["service", "method", "endpoint", "status"],
)

HTTP_REQUEST_DURATION = Histogram(
    "sentinel_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["service", "method", "endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

APP_INFO = Gauge(
    "sentinel_app_info",
    "Application info gauge (always 1)",
    ["service", "version"],
)


def observe_request(
    service: str,
    method: str,
    endpoint: str,
    status_code: int,
    duration_seconds: float,
) -> None:
    """Record HTTP request metrics."""
    status_label = str(status_code)
    HTTP_REQUESTS_TOTAL.labels(
        service=service,
        method=method,
        endpoint=endpoint,
        status=status_label,
    ).inc()
    HTTP_REQUEST_DURATION.labels(
        service=service,
        method=method,
        endpoint=endpoint,
    ).observe(duration_seconds)


def set_app_info(service: str, version: str = "0.1.0") -> None:
    """Set the application info gauge."""
    APP_INFO.labels(service=service, version=version).set(1)


def metrics_response(registry: Optional[CollectorRegistry] = None) -> Response:
    """Return a Prometheus text exposition response."""
    # Prefer default REGISTRY; multiprocess mode is optional.
    if registry is None:
        try:
            multi_registry = CollectorRegistry()
            multiprocess.MultiProcessCollector(multi_registry)
            payload = generate_latest(multi_registry)
        except Exception:
            payload = generate_latest(REGISTRY)
    else:
        payload = generate_latest(registry)

    return Response(content=payload, media_type=CONTENT_TYPE_LATEST)


async def metrics_endpoint(_request: Request) -> Response:
    """ASGI-compatible metrics endpoint handler."""
    return metrics_response()
