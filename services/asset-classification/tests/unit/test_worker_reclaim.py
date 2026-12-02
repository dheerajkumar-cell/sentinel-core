"""Startup reclaim re-enqueues stranded jobs and expires very old ones.

The database is faked: this covers the selection logic and queue effects,
not the SQL itself.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app.core.config import Settings
from app.infrastructure.workers import classification_worker as worker_module
from app.infrastructure.workers.classification_worker import ClassificationWorker


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return self._rows


class _Session:
    def __init__(self, rows):
        self._rows = rows
        self.statements = []
        self.commits = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, statement):
        self.statements.append(statement)
        return _Result(self._rows)

    async def commit(self):
        self.commits += 1


def _worker(monkeypatch, rows, **overrides):
    settings = Settings()
    for key, value in overrides.items():
        object.__setattr__(settings, key, value)
    session = _Session(rows)
    monkeypatch.setattr(worker_module, "get_session_factory", lambda: lambda: session)
    return ClassificationWorker(settings), session


@pytest.mark.asyncio
async def test_recent_orphans_are_requeued_in_creation_order(monkeypatch):
    now = datetime.now(timezone.utc)
    first, second = uuid4(), uuid4()
    worker, session = _worker(
        monkeypatch,
        [(first, now - timedelta(minutes=20)), (second, now - timedelta(minutes=2))],
    )

    counts = await worker.reclaim_orphans()

    assert counts == {"requeued": 2, "expired": 0}
    assert [worker._queue.get_nowait(), worker._queue.get_nowait()] == [first, second]
    assert session.commits == 0


@pytest.mark.asyncio
async def test_jobs_past_max_age_are_failed_not_rerun(monkeypatch):
    now = datetime.now(timezone.utc)
    stale, fresh = uuid4(), uuid4()
    worker, session = _worker(
        monkeypatch,
        [(stale, now - timedelta(hours=30)), (fresh, now - timedelta(minutes=1))],
        reclaim_max_age_seconds=3600,
    )

    counts = await worker.reclaim_orphans()

    assert counts == {"requeued": 1, "expired": 1}
    assert worker._queue.get_nowait() == fresh
    assert worker._queue.empty()
    assert len(session.statements) == 2  # select + update
    assert session.commits == 1


@pytest.mark.asyncio
async def test_reclaim_can_be_disabled(monkeypatch):
    worker, session = _worker(
        monkeypatch,
        [(uuid4(), datetime.now(timezone.utc))],
        reclaim_on_startup=False,
    )

    assert await worker.reclaim_orphans() == {"requeued": 0, "expired": 0}
    assert worker._queue.empty()
    assert session.statements == []


@pytest.mark.asyncio
async def test_database_error_never_blocks_startup(monkeypatch):
    worker = ClassificationWorker(Settings())

    def _boom():
        raise RuntimeError("database not ready")

    monkeypatch.setattr(worker_module, "get_session_factory", _boom)

    assert await worker.reclaim_orphans() == {"requeued": 0, "expired": 0}
