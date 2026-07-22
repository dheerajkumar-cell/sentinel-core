"""FastAPI dependencies for JWT auth and RBAC enforcement."""

from __future__ import annotations

from typing import Annotated, Callable, Optional, Sequence

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError

from sentinel_common.auth.jwt import TokenPayload, decode_token
from sentinel_common.auth.rbac import Role, has_all_permissions, permissions_for_roles

_bearer = HTTPBearer(auto_error=False)


async def get_optional_user(
    credentials: Annotated[
        Optional[HTTPAuthorizationCredentials], Depends(_bearer)
    ] = None,
) -> Optional[TokenPayload]:
    """Return the current user from a Bearer token, or None if missing/invalid."""
    if credentials is None or not credentials.credentials:
        return None
    try:
        payload = decode_token(credentials.credentials)
        if payload.token_type != "access":
            return None
        return payload
    except JWTError:
        return None


async def get_current_user(
    credentials: Annotated[
        Optional[HTTPAuthorizationCredentials], Depends(_bearer)
    ] = None,
) -> TokenPayload:
    """Require a valid access token; raise 401 otherwise."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_token(credentials.credentials)
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if payload.token_type != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


def require_permissions(*required: str) -> Callable[..., TokenPayload]:
    """Dependency factory that requires all listed permissions."""

    async def _dependency(
        user: Annotated[TokenPayload, Depends(get_current_user)],
    ) -> TokenPayload:
        # Union token claims with current role defaults so newly added
        # permissions (e.g. discovery:write) apply without waiting for re-login.
        effective = set(user.permissions) | permissions_for_roles(user.roles)
        if not has_all_permissions(effective, required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permissions: {', '.join(required)}",
            )
        return user

    return _dependency


def require_roles(*roles: str | Role) -> Callable[..., TokenPayload]:
    """Dependency factory that requires at least one of the listed roles."""

    allowed = {r.value if isinstance(r, Role) else str(r) for r in roles}

    async def _dependency(
        user: Annotated[TokenPayload, Depends(get_current_user)],
    ) -> TokenPayload:
        if not allowed.intersection(set(user.roles)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of roles: {', '.join(sorted(allowed))}",
            )
        return user

    return _dependency


CurrentUser = Annotated[TokenPayload, Depends(get_current_user)]
OptionalUser = Annotated[Optional[TokenPayload], Depends(get_optional_user)]
