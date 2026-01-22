# backend/models/device.py
"""Device model extensions and utilities."""

from datetime import datetime
from database import db, Device as BaseDevice


class Device(BaseDevice):
    """Extended Device model with additional methods."""
    
    def mark_as_seen(self):
        """Update last_seen timestamp."""
        self.last_seen = datetime.utcnow()
        db.session.commit()
    
    def is_recently_seen(self, hours: int = 24) -> bool:
        """Check if device was seen within the specified hours."""
        if not self.last_seen:
            return False
        time_diff = datetime.utcnow() - self.last_seen
        return time_diff.total_seconds() < (hours * 3600)
    
    def trust(self):
        """Mark device as trusted."""
        self.is_trusted = True
        self.mark_as_seen()
        db.session.commit()
    
    def untrust(self):
        """Mark device as untrusted."""
        self.is_trusted = False
        db.session.commit()
    
    def to_dict(self):
        """Convert device to dictionary representation."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "device_name": self.device_name,
            "fingerprint": self.fingerprint,
            "os": self.os,
            "browser": self.browser,
            "is_trusted": self.is_trusted,
            "is_recently_seen": self.is_recently_seen(),
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
