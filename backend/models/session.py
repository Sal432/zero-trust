
"""Session model extensions and utilities."""

from datetime import datetime
from database import db, UserSession as BaseUserSession


class UserSession(BaseUserSession):
    """Extended UserSession model with additional methods."""
    
    def is_valid(self) -> bool:
        """Check if session is still valid."""
        if not self.is_active:
            return False
        if self.expires_at and self.expires_at < datetime.utcnow():
            return False
        return True
    
    def invalidate(self):
        """Invalidate the session."""
        self.is_active = False
        db.session.commit()
    
    def refresh_expiration(self, hours: int = 24):
        """Extend session expiration time."""
        self.expires_at = datetime.utcnow() + __import__('datetime').timedelta(hours=hours)
        db.session.commit()
    
    def to_dict(self):
        """Convert session to dictionary representation."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "is_active": self.is_active,
            "is_valid": self.is_valid(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
