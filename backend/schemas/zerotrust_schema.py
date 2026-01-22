# backend/schemas/zerotrust_schema.py
"""Zero Trust decision request/response schemas."""

from typing import Optional, Dict, Any


class AccessRequest:
    """Zero Trust access request schema."""
    
    def __init__(
        self,
        user_id: int,
        resource: str,
        action: str,
        device_fingerprint: Optional[str] = None,
        ip_address: Optional[str] = None,
        geo_location: Optional[str] = None,
        user_agent: Optional[str] = None,
    ):
        self.user_id = user_id
        self.resource = resource
        self.action = action
        self.device_fingerprint = device_fingerprint
        self.ip_address = ip_address
        self.geo_location = geo_location
        self.user_agent = user_agent
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate access request."""
        if not self.user_id:
            return False, "User ID is required"
        if not self.resource:
            return False, "Resource is required"
        if not self.action:
            return False, "Action is required"
        return True, None
    
    def to_context_dict(self) -> Dict[str, Any]:
        """Convert to context dictionary for decision engine."""
        return {
            "user_id": self.user_id,
            "resource": self.resource,
            "action": self.action,
            "device_fingerprint": self.device_fingerprint,
            "ip_address": self.ip_address,
            "geo_location": self.geo_location,
            "user_agent": self.user_agent,
        }


class AccessResponse:
    """Zero Trust access response schema."""
    
    def __init__(
        self,
        decision: str,
        reason: str,
        risk_score: int,
        requires_mfa: bool = False,
        additional_context: Optional[Dict[str, Any]] = None,
    ):
        self.decision = decision  # ALLOW, DENY, REQUIRE_MFA
        self.reason = reason
        self.risk_score = risk_score
        self.requires_mfa = requires_mfa
        self.additional_context = additional_context or {}
    
    def to_dict(self):
        """Convert to dictionary."""
        return {
            "decision": self.decision,
            "reason": self.reason,
            "risk_score": self.risk_score,
            "requires_mfa": self.requires_mfa,
            "additional_context": self.additional_context,
        }
