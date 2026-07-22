"""Auth HTTP endpoints."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from jose import JWTError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_common.auth.dependencies import get_current_user, require_permissions
from sentinel_common.auth.jwt import (
    TokenPayload,
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password,
)
from sentinel_common.auth.rbac import permissions_for_roles

from app.application.use_cases.authenticate_user import (
    AuthenticateUser,
    AuthenticationError,
)
from app.application.use_cases.register_user import (
    RegisterUser,
    RegisterUserCommand,
    RegistrationError,
)
from app.domain.entities.user import User
from app.infrastructure.database import get_session
from app.infrastructure.repositories.sqlalchemy_user_repository import (
    SqlAlchemyUserRepository,
)
from app.presentation.schemas.auth import (
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserListResponse,
    UserOut,
    VerifyPasswordRequest,
    VerifyPasswordResponse,
)

router = APIRouter(tags=["auth"])


def _user_out(user: User) -> UserOut:
    roles = user.role_names
    perms = sorted(user.permission_set or permissions_for_roles(roles))
    return UserOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        is_active=user.is_active,
        roles=roles,
        permissions=perms,
        created_at=user.created_at,
    )


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> TokenResponse:
    repo = SqlAlchemyUserRepository(session)
    use_case = AuthenticateUser(repo)
    try:
        result = await use_case.execute(body.email, body.password)
        await session.commit()
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    return TokenResponse(
        access_token=result.access_token,
        refresh_token=result.refresh_token,
        token_type=result.token_type,
        user=_user_out(result.user) if result.user else None,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    body: RefreshRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> TokenResponse:
    try:
        payload = decode_token(body.refresh_token)
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        ) from exc

    if payload.token_type != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token required",
        )

    repo = SqlAlchemyUserRepository(session)
    try:
        user_id = UUID(payload.sub)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
        ) from exc

    user = await repo.get_by_id(user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    roles = user.role_names
    permissions = sorted(user.permission_set or permissions_for_roles(roles))
    subject = str(user.id)

    return TokenResponse(
        access_token=create_access_token(
            subject,
            email=user.email,
            roles=roles,
            permissions=permissions,
        ),
        refresh_token=create_refresh_token(
            subject,
            email=user.email,
            roles=roles,
        ),
        user=_user_out(user),
    )


@router.get("/me", response_model=UserOut)
async def me(
    current: Annotated[TokenPayload, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> UserOut:
    repo = SqlAlchemyUserRepository(session)
    try:
        user_id = UUID(current.sub)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
        ) from exc

    user = await repo.get_by_id(user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    return _user_out(user)


@router.post("/verify-password", response_model=VerifyPasswordResponse)
async def verify_current_password(
    body: VerifyPasswordRequest,
    current: Annotated[TokenPayload, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> VerifyPasswordResponse:
    """Confirm the caller's account password (required for destructive actions)."""
    repo = SqlAlchemyUserRepository(session)
    try:
        user_id = UUID(current.sub)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
        ) from exc

    user = await repo.get_by_id(user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )
    if not verify_password(body.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Incorrect password",
        )
    return VerifyPasswordResponse()


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    body: RegisterRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    _actor: Annotated[TokenPayload, Depends(require_permissions("users:write"))],
) -> UserOut:
    repo = SqlAlchemyUserRepository(session)
    use_case = RegisterUser(repo)
    try:
        user = await use_case.execute(
            RegisterUserCommand(
                email=body.email,
                password=body.password,
                full_name=body.full_name,
                roles=body.roles,
            )
        )
        await session.commit()
    except RegistrationError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return _user_out(user)


@router.get("/users", response_model=UserListResponse)
async def list_users(
    session: Annotated[AsyncSession, Depends(get_session)],
    _actor: Annotated[TokenPayload, Depends(require_permissions("users:read"))],
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> UserListResponse:
    repo = SqlAlchemyUserRepository(session)
    users = await repo.list_users(offset=offset, limit=limit)
    items = [_user_out(u) for u in users]
    return UserListResponse(items=items, total=len(items))
