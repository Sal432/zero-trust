# backend/api/auth_routes.py
"""Authentication API routes for FastAPI"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, status, Header
from typing import Optional
from pydantic import BaseModel, EmailStr, field_validator

from database import (
    UserCreate,
    User,
    get_user_by_username,
    get_user_by_id,
    create_user,
    user_exists,
    email_exists,
)
from auth.password_utils import (
    hash_password,
    verify_password,
    validate_password_strength,
)
from auth.token_service import (
    create_token,
    decode_token,
    get_user_id_from_token,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


# Schemas
class SignupRequest(BaseModel):
    email: EmailStr
    password: str

    @field_validator("username")
    @classmethod
    def validate_username(cls, v):
        if len(v) < 3:
            raise ValueError("Username must be at least 3 characters long")
        if len(v) > 50:
            raise ValueError("Username must not exceed 50 characters")
        if not v.replace("_", "").replace("-", "").isalnum():
            raise ValueError(
                "Username can only contain alphanumeric characters, hyphens, and underscores"
            )
        return v


class LoginRequest(BaseModel):
    """User login request"""

    username: str
    password: str





class TokenResponse(BaseModel):
    """Token response"""

    access_token: str
    token_type: str = "bearer"
    user_id: str
    user: UserResponse


class UserResponseOld(BaseModel):
    """User response"""

    id: str
    username: str
    email: str
    role: str
    is_active: bool


def get_current_user_from_header(authorization: Optional[str] = Header(None)) -> UserResponse:
    """Extract current user from Authorization header"""
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = parts[1]
    user_id = get_user_id_from_token(token)

    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive")

    return UserResponse(
        id=user.id, username=user.username, email=user.email, role=user.role, is_active=user.is_active
    )


# Routes
@router.post("/signup", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def signup(request: SignupRequest):
    """Create a new user account"""

    # Validate password strength
    is_strong, message = validate_password_strength(request.password)
    if not is_strong:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=message)

    # Check if username exists
    if user_exists(request.username):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already taken")

    # Check if email exists
    if email_exists(request.email):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

    # Hash password
    password_hash = hash_password(request.password)

    # Create user
    user_create = UserCreate(
        username=request.username, email=request.email, password=request.password, role="user"
    )

    user = create_user(user_create, password_hash)

    # Generate token
    token = create_token(user.id)

    return TokenResponse(access_token=token, token_type="bearer", user_id=user.id)


@router.post("/login", response_model=TokenResponse)
async def login(request: LoginRequest):
    """Authenticate user and return JWT token"""

    # Get user by username
    user = get_user_by_username(request.username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password"
        )

    # Verify password
    if not verify_password(request.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password"
        )

    # Check if user is active
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive")

    # Generate token
    token = create_token(user.id)

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        user_id=user.id,
        user=UserResponse(
            id=user.id,
            username=user.username,
            email=user.email,
            role=user.role,
            is_active=user.is_active
        )
    )


@router.get("/me", response_model=UserResponse)
async def get_current_user_info(authorization: Optional[str] = Header(None)):
    """Get current authenticated user information"""
    return get_current_user_from_header(authorization)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(authorization: Optional[str] = Header(None)):
    """Logout user (token invalidation would be handled server-side in production)"""
    user = get_current_user_from_header(authorization)
    # In a production system, you would invalidate the token in a blacklist
    return None


@router.post("/verify-mfa")
async def verify_mfa(request: dict):
    """Verify MFA code (stub for now)"""
    # This will be expanded with actual MFA logic
    raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail="MFA not yet implemented")
