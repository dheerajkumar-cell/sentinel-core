"""Unit tests for RBAC roles and permissions."""

from sentinel_common.auth.rbac import (
    PERMISSIONS,
    ROLE_PERMISSIONS,
    Role,
    expand_permission,
    has_all_permissions,
    has_permission,
    permissions_for_roles,
)


def test_all_roles_defined():
    assert {r.value for r in Role} == {
        "super_admin",
        "admin",
        "analyst",
        "viewer",
        "auditor",
    }


def test_super_admin_has_all_permissions():
    perms = ROLE_PERMISSIONS[Role.SUPER_ADMIN]
    assert perms == PERMISSIONS
    assert "users:write" in perms
    assert "reports:export" in perms
    assert "scans:execute" in perms


def test_viewer_is_read_only():
    perms = ROLE_PERMISSIONS[Role.VIEWER]
    assert "dashboard:read" in perms
    assert "findings:read" in perms
    assert "users:write" not in perms
    assert "scans:execute" not in perms
    assert "reports:export" not in perms


def test_auditor_can_export_reports():
    perms = ROLE_PERMISSIONS[Role.AUDITOR]
    assert "reports:export" in perms
    assert "users:read" in perms
    assert "users:write" not in perms


def test_analyst_can_run_scans():
    perms = ROLE_PERMISSIONS[Role.ANALYST]
    assert "scans:execute" in perms
    assert "findings:write" in perms
    assert "users:write" not in perms


def test_permissions_for_roles_union():
    perms = permissions_for_roles(["viewer", "auditor"])
    assert "dashboard:read" in perms
    assert "reports:export" in perms
    assert "users:read" in perms


def test_expand_permission_group():
    expanded = expand_permission("users:*")
    assert expanded == {"users:read", "users:write", "users:delete"}


def test_has_permission_direct():
    granted = {"findings:read", "dashboard:read"}
    assert has_permission(granted, "findings:read")
    assert not has_permission(granted, "findings:write")


def test_has_permission_via_wildcard_grant():
    granted = {"scans:*"}
    assert has_permission(granted, "scans:read")
    assert has_permission(granted, "scans:execute")
    assert not has_permission(granted, "findings:read")


def test_has_all_permissions():
    granted = permissions_for_roles([Role.ADMIN])
    assert has_all_permissions(granted, ["users:read", "assets:write"])
    assert not has_all_permissions(granted, ["users:delete"])  # admin lacks users:delete
