# backend/schemas/auth_schema.py
"""Authentication request/response schemas."""

from typing import Optional


class LoginRequest:
    """Login request schema."""
    
    def __init__(self, username: str, password: str, device_fingerprint: Optional[str] = None):
        self.username = username
        self.password = password
        self.device_fingerprint = device_fingerprint
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate login request."""
        if not self.username or len(self.username) < 3:
            return False, "Username must be at least 3 characters"
        if not self.password or len(self.password) < 8:
            return False, "Password must be at least 8 characters"
        return True, None


class LoginResponse:
    """Login response schema."""
    
    def __init__(
        self,
        user_id: int,
        username: str,
        access_token: str,
        refresh_token: str,
        mfa_required: bool = False,
        message: str = "Login successful",
    ):
        self.user_id = user_id
        self.username = username
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.mfa_required = mfa_required
        self.message = message
    
    def to_dict(self):
        """Convert to dictionary."""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "mfa_required": self.mfa_required,
            "message": self.message,
        }


class MFAVerifyRequest:
    """MFA verification request schema."""
    
    def __init__(self, user_id: int, mfa_code: str):
        self.user_id = user_id
        self.mfa_code = mfa_code
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate MFA request."""
        if not self.mfa_code or len(self.mfa_code) != 6 or not self.mfa_code.isdigit():
            return False, "MFA code must be 6 digits"
        return True, None


class RefreshTokenRequest:
    """Refresh token request schema."""
    
    def __init__(self, refresh_token: str):
        self.refresh_token = refresh_token
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate refresh token request."""
        if not self.refresh_token:
            return False, "Refresh token is required"
        return True, None


class ChangePasswordRequest:
    """Change password request schema."""
    
    def __init__(self, user_id: int, old_password: str, new_password: str):
        self.user_id = user_id
        self.old_password = old_password
        self.new_password = new_password
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate password change request."""
        if len(self.new_password) < 8:
            return False, "New password must be at least 8 characters"
        if self.old_password == self.new_password:
            return False, "New password must be different from old password"
        return True, None
