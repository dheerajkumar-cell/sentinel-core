"""Async SQLAlchemy database helpers."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Optional

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from sentinel_common.config import Settings, get_settings


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


_engine: Optional[AsyncEngine] = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def create_engine(database_url: Optional[str] = None, **kwargs: object) -> AsyncEngine:
    """Create an async SQLAlchemy engine."""
    settings = get_settings()
    url = database_url or settings.database_url
    echo = bool(kwargs.pop("echo", settings.is_development))
    return create_async_engine(
        url,
        echo=echo,
        pool_pre_ping=True,
        **kwargs,  # type: ignore[arg-type]
    )


def init_db(settings: Optional[Settings] = None) -> async_sessionmaker[AsyncSession]:
    """Initialize global engine and session factory."""
    global _engine, _session_factory
    cfg = settings or get_settings()
    _engine = create_engine(cfg.database_url)
    _session_factory = async_sessionmaker(
        bind=_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return _session_factory


def get_engine() -> AsyncEngine:
    """Return the global engine, initializing if needed."""
    global _engine
    if _engine is None:
        init_db()
    assert _engine is not None
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the global session factory, initializing if needed."""
    global _session_factory
    if _session_factory is None:
        init_db()
    assert _session_factory is not None
    return _session_factory


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency that yields an AsyncSession."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def check_database(engine: Optional[AsyncEngine] = None) -> bool:
    """Return True if a simple SELECT 1 succeeds."""
    from sqlalchemy import text

    eng = engine or get_engine()
    try:
        async with eng.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


async def dispose_db() -> None:
    """Dispose the global engine (call on shutdown)."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None
