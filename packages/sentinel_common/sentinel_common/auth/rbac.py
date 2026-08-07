"""Role-based access control definitions for Sentinel Core."""

from __future__ import annotations

from enum import Enum
from typing import Iterable, Set


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    AUDITOR = "auditor"


# Fine-grained permissions
PERMISSIONS: frozenset[str] = frozenset(
    {
        "users:read",
        "users:write",
        "users:delete",
        "assets:read",
        "assets:write",
        "assets:delete",
        "scans:read",
        "scans:write",
        "scans:cancel",
        "scans:execute",
        "scans:delete",
        "findings:read",
        "findings:write",
        "findings:delete",
        "schedules:read",
        "schedules:write",
        "schedules:delete",
        "notifications:read",
        "notifications:write",
        "notifications:send",
        "dashboard:read",
        "dashboard:write",
        "reports:export",
        "intelligence:read",
        "intelligence:write",
        "discovery:read",
        "discovery:write",
        "classification:read",
        "classification:write",
        "infrastructure:read",
        "infrastructure:write",
        "webenum:read",
        "webenum:write",
        "vulnerability:read",
        "vulnerability:write",
    }
)

# Wildcard-style groupings for documentation / seed convenience
PERMISSION_GROUPS: dict[str, frozenset[str]] = {
    "users:*": frozenset(p for p in PERMISSIONS if p.startswith("users:")),
    "assets:*": frozenset(p for p in PERMISSIONS if p.startswith("assets:")),
    "scans:*": frozenset(p for p in PERMISSIONS if p.startswith("scans:")),
    "findings:*": frozenset(p for p in PERMISSIONS if p.startswith("findings:")),
    "schedules:*": frozenset(p for p in PERMISSIONS if p.startswith("schedules:")),
    "notifications:*": frozenset(p for p in PERMISSIONS if p.startswith("notifications:")),
    "dashboard:*": frozenset(p for p in PERMISSIONS if p.startswith("dashboard:")),
    "intelligence:*": frozenset(p for p in PERMISSIONS if p.startswith("intelligence:")),
    "discovery:*": frozenset(p for p in PERMISSIONS if p.startswith("discovery:")),
    "classification:*": frozenset(p for p in PERMISSIONS if p.startswith("classification:")),
    "infrastructure:*": frozenset(p for p in PERMISSIONS if p.startswith("infrastructure:")),
    "webenum:*": frozenset(p for p in PERMISSIONS if p.startswith("webenum:")),
    "vulnerability:*": frozenset(p for p in PERMISSIONS if p.startswith("vulnerability:")),
    "reports:export": frozenset({"reports:export"}),
}


def _all_permissions() -> frozenset[str]:
    return PERMISSIONS


ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.SUPER_ADMIN: _all_permissions(),
    Role.ADMIN: frozenset(
        {
            "users:read",
            "users:write",
            "assets:read",
            "assets:write",
            "assets:delete",
            "scans:read",
            "scans:write",
            "scans:cancel",
            "scans:execute",
            "scans:delete",
            "findings:read",
            "findings:write",
            "findings:delete",
            "schedules:read",
            "schedules:write",
            "schedules:delete",
            "notifications:read",
            "notifications:write",
            "notifications:send",
            "dashboard:read",
            "dashboard:write",
            "reports:export",
            "intelligence:read",
            "intelligence:write",
            "discovery:read",
            "discovery:write",
            "classification:read",
            "classification:write",
            "infrastructure:read",
            "infrastructure:write",
            "webenum:read",
            "webenum:write",
            "vulnerability:read",
            "vulnerability:write",
        }
    ),
    Role.ANALYST: frozenset(
        {
            "assets:read",
            "scans:read",
            "scans:write",
            "scans:cancel",
            "scans:execute",
            "findings:read",
            "findings:write",
            "schedules:read",
            "schedules:write",
            "notifications:read",
            "dashboard:read",
            "reports:export",
            "intelligence:read",
            "intelligence:write",
            "discovery:read",
            "discovery:write",
            "classification:read",
            "classification:write",
            "infrastructure:read",
            "infrastructure:write",
            "webenum:read",
            "webenum:write",
            "vulnerability:read",
            "vulnerability:write",
        }
    ),
    Role.VIEWER: frozenset(
        {
            "assets:read",
            "scans:read",
            "findings:read",
            "schedules:read",
            "notifications:read",
            "dashboard:read",
            "intelligence:read",
            "discovery:read",
            "classification:read",
            "infrastructure:read",
            "webenum:read",
            "vulnerability:read",
        }
    ),
    Role.AUDITOR: frozenset(
        {
            "users:read",
            "assets:read",
            "scans:read",
            "findings:read",
            "schedules:read",
            "notifications:read",
            "dashboard:read",
            "reports:export",
            "intelligence:read",
            "discovery:read",
            "classification:read",
            "infrastructure:read",
            "webenum:read",
            "vulnerability:read",
        }
    ),
}


def expand_permission(permission: str) -> Set[str]:
    """Expand a permission or group key into concrete permission strings."""
    if permission in PERMISSION_GROUPS:
        return set(PERMISSION_GROUPS[permission])
    if permission.endswith(":*"):
        prefix = permission[:-1]  # keep trailing colon → "users:"
        return {p for p in PERMISSIONS if p.startswith(prefix)}
    return {permission}


def permissions_for_roles(roles: Iterable[str | Role]) -> Set[str]:
    """Union of permissions granted by the given roles."""
    result: Set[str] = set()
    for role in roles:
        try:
            role_enum = role if isinstance(role, Role) else Role(str(role))
        except ValueError:
            continue
        result.update(ROLE_PERMISSIONS.get(role_enum, frozenset()))
    return result


def has_permission(
    granted: Iterable[str],
    required: str,
) -> bool:
    """Return True if `required` is covered by `granted` (supports group wildcards)."""
    granted_set = set(granted)
    needed = expand_permission(required)
    if needed.issubset(granted_set):
        return True
    # Also accept explicit wildcard grants like "users:*" in the token
    for grant in granted_set:
        if grant.endswith(":*"):
            expanded = expand_permission(grant)
            if needed.issubset(expanded):
                return True
    return False


def has_all_permissions(granted: Iterable[str], required: Iterable[str]) -> bool:
    """Return True if every required permission is satisfied."""
    return all(has_permission(granted, perm) for perm in required)
