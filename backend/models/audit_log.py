# backend/models/audit_log.py
"""Audit log model extensions and utilities."""

from datetime import datetime
from database import db, AuditLog as BaseAuditLog


class AuditLog(BaseAuditLog):
    """Extended AuditLog model with additional methods."""
    
    def to_dict(self):
        """Convert audit log to dictionary representation."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "action": self.action,
            "resource": self.resource,
            "status": self.status,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }
    
    @staticmethod
    def log_action(
        action: str,
        resource: str,
        status: str,
        user_id: int = None,
        ip_address: str = None,
        user_agent: str = None,
    ) -> "AuditLog":
        """
        Create and save an audit log entry.
        
        Args:
            action: The action performed (e.g., "LOGIN", "ACCESS_RESOURCE")
            resource: The resource accessed or modified
            status: The result (e.g., "SUCCESS", "FAILURE")
            user_id: ID of the user performing the action
            ip_address: IP address of the request
            user_agent: User agent string
        
        Returns:
            The created AuditLog instance
        """
        log = AuditLog(
            action=action,
            resource=resource,
            status=status,
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent,
            timestamp=datetime.utcnow(),
        )
        db.session.add(log)
        db.session.commit()
        return log
