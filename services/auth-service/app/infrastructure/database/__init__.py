"""Database package."""

from app.infrastructure.database.session import get_session

__all__ = ["get_session"]
