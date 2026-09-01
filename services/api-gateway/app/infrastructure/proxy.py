"""HTTP reverse-proxy helper using httpx."""

from __future__ import annotations

from typing import Iterable

import httpx
from fastapi import Request, Response

from sentinel_common.logging import get_logger

logger = get_logger(__name__)

_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}


def _filter_headers(headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    return {k: v for k, v in headers if k.lower() not in _HOP_BY_HOP}


_ANALYZE_TIMEOUT = httpx.Timeout(900.0, connect=5.0)


def _request_timeout(method: str, path: str) -> httpx.Timeout | None:
    normalized = path.rstrip("/")
    if (
        method.upper() == "POST"
        and "/ai-analysis/scans/" in normalized
        and normalized.endswith("/analyze")
    ):
        return _ANALYZE_TIMEOUT
    return None


async def proxy_request(
    *,
    client: httpx.AsyncClient,
    request: Request,
    upstream_base: str,
    upstream_path: str,
) -> Response:
    """Forward the incoming request to an upstream service and return its response."""
    url = f"{upstream_base.rstrip('/')}{upstream_path}"
    if request.url.query:
        url = f"{url}?{request.url.query}"

    body = await request.body()
    headers = _filter_headers(request.headers.items())

    # Propagate request / correlation IDs when present
    request_id = getattr(request.state, "request_id", None)
    correlation_id = getattr(request.state, "correlation_id", None)
    if request_id:
        headers["X-Request-ID"] = request_id
    if correlation_id:
        headers["X-Correlation-ID"] = correlation_id

    try:
        timeout = _request_timeout(request.method, upstream_path)
        upstream = await client.request(
            method=request.method,
            url=url,
            content=body if body else None,
            headers=headers,
            **({"timeout": timeout} if timeout is not None else {}),
        )
    except httpx.RequestError as exc:
        logger.warning("upstream_unreachable", url=url, error=str(exc))
        return Response(
            content=f'{{"detail":"Upstream unavailable","upstream":"{upstream_base}"}}',
            status_code=502,
            media_type="application/json",
        )

    response_headers = _filter_headers(upstream.headers.items())
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        headers=response_headers,
        media_type=upstream.headers.get("content-type"),
    )
