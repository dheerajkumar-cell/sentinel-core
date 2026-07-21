"""Authentication and authorization utilities."""

from sentinel_common.auth.dependencies import (
    get_current_user,
    get_optional_user,
    require_permissions,
    require_roles,
)
from sentinel_common.auth.jwt import (
    TokenPayload,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from sentinel_common.auth.rbac import (
    PERMISSIONS,
    ROLE_PERMISSIONS,
    Role,
    has_permission,
    permissions_for_roles,
)

__all__ = [
    "TokenPayload",
    "create_access_token",
    "create_refresh_token",
    "decode_token",
    "hash_password",
    "verify_password",
    "PERMISSIONS",
    "ROLE_PERMISSIONS",
    "Role",
    "has_permission",
    "permissions_for_roles",
    "get_current_user",
    "get_optional_user",
    "require_permissions",
    "require_roles",
]
