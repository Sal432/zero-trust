# backend/models/user.py
"""User model extensions and utilities."""

from datetime import datetime, timedelta
from database import db, User as BaseUser


class User(BaseUser):
    """Extended User model with additional methods."""
    
    def is_locked(self) -> bool:
        """Check if user account is currently locked."""
        if self.locked_until is None:
            return False
        return self.locked_until > datetime.utcnow()
    
    def reset_failed_attempts(self):
        """Reset failed login attempts and unlock account."""
        self.failed_login_attempts = 0
        self.locked_until = None
        db.session.commit()
    
    def increment_failed_attempts(self):
        """Increment failed login attempts and lock if threshold exceeded."""
        max_attempts = 5
        lock_time_minutes = 15
        
        self.failed_login_attempts += 1
        
        if self.failed_login_attempts >= max_attempts:
            self.locked_until = datetime.utcnow() + timedelta(minutes=lock_time_minutes)
        
        db.session.commit()
    
    def get_active_sessions(self):
        """Get all active sessions for this user."""
        return [s for s in self.sessions if s.is_active and (s.expires_at is None or s.expires_at > datetime.utcnow())]
    
    def get_trusted_devices(self):
        """Get all trusted devices for this user."""
        return [d for d in self.devices if d.is_trusted]
    
    def to_dict(self):
        """Convert user to dictionary representation."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "is_active": self.is_active,
            "is_locked": self.is_locked(),
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
