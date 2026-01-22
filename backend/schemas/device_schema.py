# backend/schemas/device_schema.py
"""Device request/response schemas."""

from typing import Optional


class DeviceRegistrationRequest:
    """Device registration request schema."""
    
    def __init__(
        self,
        user_id: int,
        device_name: str,
        fingerprint: str,
        os: str,
        browser: str,
    ):
        self.user_id = user_id
        self.device_name = device_name
        self.fingerprint = fingerprint
        self.os = os
        self.browser = browser
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate device registration request."""
        if not self.device_name or len(self.device_name) < 1:
            return False, "Device name is required"
        if not self.fingerprint or len(self.fingerprint) < 10:
            return False, "Device fingerprint is invalid"
        if not self.os:
            return False, "OS is required"
        return True, None


class DeviceTrustRequest:
    """Device trust request schema."""
    
    def __init__(self, device_id: int, trust: bool):
        self.device_id = device_id
        self.trust = trust
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate device trust request."""
        if not isinstance(self.trust, bool):
            return False, "Trust must be a boolean value"
        return True, None


class DeviceResponse:
    """Device response schema."""
    
    def __init__(
        self,
        id: int,
        device_name: str,
        fingerprint: str,
        os: str,
        browser: str,
        is_trusted: bool,
        last_seen: Optional[str] = None,
    ):
        self.id = id
        self.device_name = device_name
        self.fingerprint = fingerprint
        self.os = os
        self.browser = browser
        self.is_trusted = is_trusted
        self.last_seen = last_seen
    
    def to_dict(self):
        """Convert to dictionary."""
        return {
            "id": self.id,
            "device_name": self.device_name,
            "fingerprint": self.fingerprint,
            "os": self.os,
            "browser": self.browser,
            "is_trusted": self.is_trusted,
            "last_seen": self.last_seen,
        }
