"""Gateway introspection endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.core.routes import UpstreamRoute

router = APIRouter(prefix="/gateway", tags=["gateway"])


@router.get("/routes")
async def list_routes(request: Request) -> dict:
    """Return the configured reverse-proxy route table."""
    routes: list[UpstreamRoute] = request.app.state.route_table
    return {
        "service": "api-gateway",
        "routes": [
            {
                "name": r.name,
                "prefix": r.prefix,
                "upstream": r.base_url,
                "description": r.description,
            }
            for r in routes
        ],
    }
