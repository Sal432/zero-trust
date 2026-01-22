"""
Authentication Routes - Login endpoint and token management
"""
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel
from auth.login_service import login_user, create_default_user

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str
    user: dict


class LogoutRequest(BaseModel):
    pass


@router.post("/login", response_model=LoginResponse)
async def login(request: LoginRequest):
    """
    Login endpoint - authenticate user and return JWT token
    
    Test credentials:
    - admin/admin123
    - user/user123
    """
    # Create default users if they don't exist
    create_default_user()
    
    success, token, user_data = login_user(request.username, request.password)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user_data
    }


@router.post("/logout")
async def logout(request: LogoutRequest):
    """Logout endpoint - currently just returns success"""
    # In production, you'd invalidate the token in a blacklist
    return {"message": "Successfully logged out"}
