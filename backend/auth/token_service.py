# backend/auth/token_service.py
"""JWT Token service for FastAPI"""

from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
import jwt
from fastapi import HTTPException, status

try:
    from config import get_settings
except ImportError:
    from ..config import get_settings


def create_token(user_id: str, expires_delta: Optional[timedelta] = None) -> str:
    """
    Create a JWT token for a user.
    
    Args:
        user_id: The user's ID
        expires_delta: Optional custom expiration time
        
    Returns:
        JWT token string
    """
    settings = get_settings()

    now = datetime.now(timezone.utc)

    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.JWT_EXPIRATION_MINUTES)

    payload = {"sub": user_id, "iat": now, "exp": expire}

    encoded_jwt = jwt.encode(
        payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
    )

    return encoded_jwt


def decode_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Decode and verify a JWT token.
    
    Args:
        token: JWT token string
        
    Returns:
        Decoded token payload or None if invalid
    """
    settings = get_settings()

    try:
        payload = jwt.decode(
            token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
        )
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def verify_token(token: str) -> bool:
    """
    Verify if a token is valid and not expired.
    
    Args:
        token: JWT token string
        
    Returns:
        True if valid, False otherwise
    """
    try:
        payload = decode_token(token)
        return payload is not None
    except Exception:
        return False


def get_user_id_from_token(token: str) -> Optional[str]:
    """
    Extract user ID from a token.
    
    Args:
        token: JWT token string
        
    Returns:
        User ID or None if invalid
    """
    payload = decode_token(token)
    if payload:
        return payload.get("sub")
    return None
