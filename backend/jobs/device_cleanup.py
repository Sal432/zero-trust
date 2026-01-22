# backend/jobs/device_cleanup.py
"""Device cleanup and maintenance job."""

from datetime import datetime, timedelta
from database import db, Device


class DeviceCleanupJob:
    """Clean up old and dormant devices."""
    
    @staticmethod
    def run(days_dormant: int = 90):
        """
        Mark devices as dormant/inactive if not seen in specified days.
        
        Args:
            days_dormant: Number of days without activity to mark as dormant
        """
        cutoff_time = datetime.utcnow() - timedelta(days=days_dormant)
        
        # Find devices not seen in N days
        dormant_devices = Device.query.filter(
            db.or_(
                Device.last_seen < cutoff_time,
                Device.last_seen.is_(None),
            )
        ).all()
        
        # Mark as untrusted if dormant
        untrusted_count = 0
        for device in dormant_devices:
            if device.is_trusted:
                device.untrust()
                untrusted_count += 1
        
        db.session.commit()
        
        return {
            "job": "device_cleanup",
            "devices_untrusted": untrusted_count,
            "total_dormant": len(dormant_devices),
            "days_dormant": days_dormant,
            "timestamp": datetime.utcnow().isoformat(),
        }
    
    @staticmethod
    def cleanup_expired_sessions():
        """Clean up expired user sessions."""
        from database import UserSession
        
        cutoff_time = datetime.utcnow()
        
        expired = UserSession.query.filter(
            UserSession.expires_at < cutoff_time
        ).delete()
        
        db.session.commit()
        
        return {
            "job": "session_cleanup",
            "sessions_deleted": expired,
            "timestamp": datetime.utcnow().isoformat(),
        }
