# backend/zerotrust/trust_score.py
"""Calculate trust score for users and devices."""

from typing import Optional
from datetime import datetime, timedelta
from database import User, Device


class TrustScoreCalculator:
    """Calculate trust scores."""
    
    @staticmethod
    def calculate_user_trust_score(user: User) -> int:
        """
        Calculate trust score for a user (0-100).
        
        Args:
            user: User object
        
        Returns:
            Trust score (0-100, higher is more trustworthy)
        """
        score = 100  # Start at maximum
        
        # Deduct for account issues
        if user.is_locked():
            score -= 40
        
        if user.failed_login_attempts > 0:
            score -= min(30, user.failed_login_attempts * 10)
        
        if not user.is_active:
            score -= 50
        
        # Bonus for email verification (if tracked)
        # score += 10
        
        return max(0, score)
    
    @staticmethod
    def calculate_device_trust_score(device: Device) -> int:
        """
        Calculate trust score for a device (0-100).
        
        Args:
            device: Device object
        
        Returns:
            Trust score (0-100)
        """
        score = 0
        
        # Device explicitly trusted
        if device.is_trusted:
            score += 80
        else:
            score += 20
        
        # Recently seen
        if device.is_recently_seen(hours=24):
            score += 10
        
        # Has OS and browser info
        if device.os and device.browser:
            score += 10
        
        return min(100, score)
    
    @staticmethod
    def calculate_session_trust_score(
        user: User,
        device: Optional[Device],
        session_age_hours: float,
    ) -> int:
        """
        Calculate trust score for current session.
        
        Args:
            user: User object
            device: Device object (optional)
            session_age_hours: Age of session in hours
        
        Returns:
            Trust score (0-100)
        """
        user_score = TrustScoreCalculator.calculate_user_trust_score(user)
        
        device_score = 50  # Default if no device
        if device:
            device_score = TrustScoreCalculator.calculate_device_trust_score(device)
        
        # Average scores
        combined_score = (user_score + device_score) // 2
        
        # Deduct for session age (sessions get older = less trustworthy)
        if session_age_hours > 24:
            combined_score -= min(20, int(session_age_hours - 24) // 12)
        
        return max(0, combined_score)
    
    @staticmethod
    def get_trust_level(score: int) -> str:
        """
        Get trust level name for a score.
        
        Args:
            score: Trust score (0-100)
        
        Returns:
            Trust level name
        """
        if score >= 80:
            return "VERY_HIGH"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 20:
            return "LOW"
        else:
            return "VERY_LOW"
