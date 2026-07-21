"""JWT token helpers and password hashing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import uuid4

from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, Field

from sentinel_common.config import get_settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class TokenPayload(BaseModel):
    """Decoded JWT claims used across services."""

    sub: str
    email: Optional[str] = None
    roles: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    token_type: str = "access"
    jti: Optional[str] = None
    exp: Optional[int] = None
    iat: Optional[int] = None


def hash_password(password: str) -> str:
    """Hash a plaintext password with bcrypt."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a bcrypt hash."""
    return pwd_context.verify(plain_password, hashed_password)


def _create_token(
    *,
    subject: str,
    token_type: str,
    expires_delta: timedelta,
    email: Optional[str] = None,
    roles: Optional[list[str]] = None,
    permissions: Optional[list[str]] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "email": email,
        "roles": roles or [],
        "permissions": permissions or [],
        "token_type": token_type,
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def create_access_token(
    subject: str,
    *,
    email: Optional[str] = None,
    roles: Optional[list[str]] = None,
    permissions: Optional[list[str]] = None,
    expires_minutes: Optional[int] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Create a signed JWT access token."""
    settings = get_settings()
    minutes = expires_minutes or settings.jwt_access_token_expire_minutes
    return _create_token(
        subject=subject,
        token_type="access",
        expires_delta=timedelta(minutes=minutes),
        email=email,
        roles=roles,
        permissions=permissions,
        extra_claims=extra_claims,
    )


def create_refresh_token(
    subject: str,
    *,
    email: Optional[str] = None,
    roles: Optional[list[str]] = None,
    expires_days: Optional[int] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Create a signed JWT refresh token."""
    settings = get_settings()
    days = expires_days or settings.jwt_refresh_token_expire_days
    return _create_token(
        subject=subject,
        token_type="refresh",
        expires_delta=timedelta(days=days),
        email=email,
        roles=roles,
        permissions=[],
        extra_claims=extra_claims,
    )


def decode_token(token: str) -> TokenPayload:
    """Decode and validate a JWT, raising JWTError on failure."""
    settings = get_settings()
    try:
        data = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
        )
        return TokenPayload.model_validate(data)
    except JWTError:
        raise
    except Exception as exc:
        raise JWTError(str(exc)) from exc
