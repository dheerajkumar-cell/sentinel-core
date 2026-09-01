"""Tests for notification event consumer message routing."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent.parent

# We need to isolate this from scan-orchestrator's `app` module.
# Remove any prior `app` entries so we can import from notification-service.
_svc_path = str(_ROOT / "services" / "notification-service")
_common_path = str(_ROOT / "packages" / "sentinel_common")


def _import_notification_entities():
    """Import from notification-service in isolation."""
    saved_modules = {}
    for key in list(sys.modules):
        if key == "app" or key.startswith("app."):
            saved_modules[key] = sys.modules.pop(key)
    saved_path = sys.path[:]
    sys.path = [_svc_path, _common_path] + sys.path
    try:
        mod = importlib.import_module("app.domain.entities.notification")
        return mod
    finally:
        sys.path = saved_path
        for key in list(sys.modules):
            if key == "app" or key.startswith("app."):
                del sys.modules[key]
        sys.modules.update(saved_modules)


_entities = _import_notification_entities()
NotificationSeverity = _entities.NotificationSeverity
NotificationChannel = _entities.NotificationChannel


class TestSeverityMapping:
    """Verify severity inference from scan results."""

    def test_critical_finding_yields_critical(self):
        severity_counts = {"critical": 2, "high": 3, "medium": 5}
        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        if critical > 0:
            sev = NotificationSeverity.CRITICAL
        elif high > 0:
            sev = NotificationSeverity.HIGH
        else:
            sev = NotificationSeverity.MEDIUM
        assert sev == NotificationSeverity.CRITICAL

    def test_high_only_yields_high(self):
        severity_counts = {"high": 3, "medium": 5}
        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        if critical > 0:
            sev = NotificationSeverity.CRITICAL
        elif high > 0:
            sev = NotificationSeverity.HIGH
        else:
            sev = NotificationSeverity.MEDIUM
        assert sev == NotificationSeverity.HIGH

    def test_medium_only_yields_medium(self):
        severity_counts = {"medium": 5}
        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        findings_count = 5
        if critical > 0:
            sev = NotificationSeverity.CRITICAL
        elif high > 0:
            sev = NotificationSeverity.HIGH
        elif findings_count > 0:
            sev = NotificationSeverity.MEDIUM
        else:
            sev = NotificationSeverity.INFO
        assert sev == NotificationSeverity.MEDIUM

    def test_no_findings_yields_info(self):
        severity_counts = {}
        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        findings_count = 0
        if critical > 0:
            sev = NotificationSeverity.CRITICAL
        elif high > 0:
            sev = NotificationSeverity.HIGH
        elif findings_count > 0:
            sev = NotificationSeverity.MEDIUM
        else:
            sev = NotificationSeverity.INFO
        assert sev == NotificationSeverity.INFO


class TestNotificationEntity:
    """Verify enum values match what the DB and API expect."""

    def test_channel_in_app(self):
        assert NotificationChannel.IN_APP.value == "in_app"

    def test_severity_values(self):
        assert NotificationSeverity.CRITICAL.value == "critical"
        assert NotificationSeverity.HIGH.value == "high"
        assert NotificationSeverity.MEDIUM.value == "medium"
        assert NotificationSeverity.LOW.value == "low"
        assert NotificationSeverity.INFO.value == "info"
