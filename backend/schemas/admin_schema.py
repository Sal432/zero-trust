# backend/schemas/admin_schema.py
"""Admin request/response schemas."""

from typing import Optional, List


class PolicyRequest:
    """Policy management request schema."""
    
    def __init__(
        self,
        role: str,
        resource: str,
        action: str,
        allow: bool,
    ):
        self.role = role
        self.resource = resource
        self.action = action
        self.allow = allow
    
    def validate(self) -> tuple[bool, Optional[str]]:
        """Validate policy request."""
        if not self.role or len(self.role) < 1:
            return False, "Role is required"
        if not self.resource or len(self.resource) < 1:
            return False, "Resource is required"
        if not self.action or len(self.action) < 1:
            return False, "Action is required"
        return True, None


class RiskEventResponse:
    """Risk event response schema."""
    
    def __init__(
        self,
        id: int,
        user_id: Optional[int],
        anomaly_type: str,
        risk_score: int,
        risk_level: str,
        description: str,
        detected_at: str,
    ):
        self.id = id
        self.user_id = user_id
        self.anomaly_type = anomaly_type
        self.risk_score = risk_score
        self.risk_level = risk_level
        self.description = description
        self.detected_at = detected_at
    
    def to_dict(self):
        """Convert to dictionary."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "anomaly_type": self.anomaly_type,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "description": self.description,
            "detected_at": self.detected_at,
        }


class SystemStatsResponse:
    """System statistics response schema."""
    
    def __init__(
        self,
        total_users: int,
        active_sessions: int,
        trusted_devices: int,
        risk_events_today: int,
        average_risk_score: float,
    ):
        self.total_users = total_users
        self.active_sessions = active_sessions
        self.trusted_devices = trusted_devices
        self.risk_events_today = risk_events_today
        self.average_risk_score = average_risk_score
    
    def to_dict(self):
        """Convert to dictionary."""
        return {
            "total_users": self.total_users,
            "active_sessions": self.active_sessions,
            "trusted_devices": self.trusted_devices,
            "risk_events_today": self.risk_events_today,
            "average_risk_score": self.average_risk_score,
        }
