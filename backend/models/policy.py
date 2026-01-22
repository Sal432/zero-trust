# backend/models/policy.py
"""Policy model extensions and utilities."""

from database import db, AccessPolicy as BaseAccessPolicy


class Policy(BaseAccessPolicy):
    """Extended AccessPolicy model with additional methods."""
    
    def to_dict(self):
        """Convert policy to dictionary representation."""
        return {
            "id": self.id,
            "role": self.role,
            "resource": self.resource,
            "action": self.action,
            "allow": self.allow,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
    
    @staticmethod
    def get_policy_for_role(role: str, resource: str, action: str) -> "Policy":
        """Get a specific policy for a role/resource/action combination."""
        return Policy.query.filter_by(
            role=role,
            resource=resource,
            action=action,
        ).first()
    
    @staticmethod
    def get_role_policies(role: str) -> list:
        """Get all policies for a specific role."""
        return Policy.query.filter_by(role=role).all()
