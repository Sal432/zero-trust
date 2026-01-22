# backend/utils/time_utils.py
"""Time and datetime utility functions."""

from datetime import datetime, timedelta
from typing import Optional


class TimeUtils:
    """Time utility functions."""
    
    @staticmethod
    def get_utc_now() -> datetime:
        """Get current UTC datetime."""
        return datetime.utcnow()
    
    @staticmethod
    def get_timestamp() -> int:
        """Get current Unix timestamp."""
        return int(datetime.utcnow().timestamp())
    
    @staticmethod
    def add_hours(dt: datetime, hours: int) -> datetime:
        """Add hours to a datetime."""
        return dt + timedelta(hours=hours)
    
    @staticmethod
    def add_minutes(dt: datetime, minutes: int) -> datetime:
        """Add minutes to a datetime."""
        return dt + timedelta(minutes=minutes)
    
    @staticmethod
    def add_days(dt: datetime, days: int) -> datetime:
        """Add days to a datetime."""
        return dt + timedelta(days=days)
    
    @staticmethod
    def is_expired(expiration_time: datetime) -> bool:
        """Check if a datetime has expired."""
        return datetime.utcnow() > expiration_time
    
    @staticmethod
    def time_until_expiration(expiration_time: datetime) -> Optional[timedelta]:
        """Get time remaining until expiration."""
        now = datetime.utcnow()
        if now > expiration_time:
            return None
        return expiration_time - now
    
    @staticmethod
    def format_iso(dt: datetime) -> str:
        """Format datetime as ISO 8601 string."""
        return dt.isoformat()
    
    @staticmethod
    def parse_iso(date_string: str) -> datetime:
        """Parse ISO 8601 datetime string."""
        return datetime.fromisoformat(date_string.replace('Z', '+00:00'))
    
    @staticmethod
    def seconds_since(start_time: datetime) -> int:
        """Get seconds elapsed since a datetime."""
        return int((datetime.utcnow() - start_time).total_seconds())
    
    @staticmethod
    def is_within_hours(dt: datetime, hours: int) -> bool:
        """Check if a datetime is within the specified hours."""
        return TimeUtils.seconds_since(dt) < (hours * 3600)
    
    @staticmethod
    def is_within_minutes(dt: datetime, minutes: int) -> bool:
        """Check if a datetime is within the specified minutes."""
        return TimeUtils.seconds_since(dt) < (minutes * 60)
