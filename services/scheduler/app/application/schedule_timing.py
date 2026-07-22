"""Helpers for one-time and interval schedule timing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional

IntervalUnit = Literal["minutes", "hours", "days"]

UNIT_TO_SECONDS = {
    "minutes": 60,
    "hours": 3600,
    "days": 86400,
}

UNIT_SUFFIX = {
    "minutes": "m",
    "hours": "h",
    "days": "d",
}

SUFFIX_TO_UNIT = {v: k for k, v in UNIT_SUFFIX.items()}


def interval_timedelta(value: int, unit: IntervalUnit) -> timedelta:
    if value < 1:
        raise ValueError("interval_value must be >= 1")
    if unit not in UNIT_TO_SECONDS:
        raise ValueError("interval_unit must be minutes, hours, or days")
    return timedelta(seconds=value * UNIT_TO_SECONDS[unit])


def encode_interval_expression(value: int, unit: IntervalUnit) -> str:
    return f"every:{value}{UNIT_SUFFIX[unit]}"


def parse_interval_expression(expression: str) -> Optional[tuple[int, IntervalUnit]]:
    raw = (expression or "").strip().lower()
    if not raw.startswith("every:"):
        return None
    body = raw[len("every:") :]
    if len(body) < 2:
        return None
    suffix = body[-1]
    unit = SUFFIX_TO_UNIT.get(suffix)
    if unit is None:
        return None
    try:
        value = int(body[:-1])
    except ValueError:
        return None
    if value < 1:
        return None
    return value, unit  # type: ignore[return-value]


def compute_next_run(
    *,
    schedule_type: str,
    now: Optional[datetime] = None,
    run_at: Optional[datetime] = None,
    interval_value: Optional[int] = None,
    interval_unit: Optional[IntervalUnit] = None,
    cron_expression: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
) -> tuple[str, datetime, dict[str, Any], bool]:
    """
    Return (cron_expression, next_run_at, metadata, enabled).

    enabled is False only when a one-time run_at is invalid (should not happen after validation).
    """
    now = now or datetime.now(timezone.utc)
    meta = dict(metadata or {})
    kind = schedule_type.lower().strip()

    if kind == "once":
        if run_at is None:
            raise ValueError("run_at is required for one-time schedules")
        when = run_at if run_at.tzinfo else run_at.replace(tzinfo=timezone.utc)
        if when <= now:
            raise ValueError("run_at must be in the future")
        meta.update({"kind": "once", "run_at": when.isoformat()})
        return "once", when, meta, True

    if kind == "interval":
        if interval_value is None or interval_unit is None:
            # Fall back to metadata / expression if present
            parsed = parse_interval_expression(cron_expression or "")
            if parsed:
                interval_value, interval_unit = parsed
            elif meta.get("interval_value") and meta.get("interval_unit"):
                interval_value = int(meta["interval_value"])
                interval_unit = meta["interval_unit"]  # type: ignore[assignment]
            else:
                raise ValueError("interval_value and interval_unit are required")
        delta = interval_timedelta(int(interval_value), interval_unit)  # type: ignore[arg-type]
        expr = encode_interval_expression(int(interval_value), interval_unit)  # type: ignore[arg-type]
        meta.update(
            {
                "kind": "interval",
                "interval_value": int(interval_value),
                "interval_unit": interval_unit,
            }
        )
        return expr, now + delta, meta, True

    # cron / legacy
    expr = (cron_expression or "").strip()
    if not expr:
        raise ValueError("cron_expression is required for cron schedules")
    meta.setdefault("kind", "cron")
    # Placeholder until full cron evaluation exists — run within a minute so UI is testable
    return expr, now + timedelta(minutes=1), meta, True


def advance_after_run(row_expression: str, meta: dict[str, Any], now: datetime) -> tuple[Optional[datetime], bool]:
    """
    After a trigger, return (next_run_at, still_enabled).
    One-time schedules are disabled; intervals advance; cron placeholders +24h.
    """
    kind = (meta or {}).get("kind")
    expr = (row_expression or "").strip().lower()

    if kind == "once" or expr == "once":
        return None, False

    parsed = parse_interval_expression(row_expression)
    if kind == "interval" or parsed:
        if not parsed:
            value = int(meta.get("interval_value") or 0)
            unit = meta.get("interval_unit")
            if value < 1 or unit not in UNIT_TO_SECONDS:
                return now + timedelta(hours=24), True
            delta = interval_timedelta(value, unit)  # type: ignore[arg-type]
        else:
            delta = interval_timedelta(parsed[0], parsed[1])
        return now + delta, True

    return now + timedelta(hours=24), True
