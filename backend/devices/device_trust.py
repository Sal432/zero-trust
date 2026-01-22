# backend/devices/device_trust.py
"""Device trust evaluation."""

from datetime import datetime, timedelta
from typing import Optional, Tuple
from database import db, Device


class DeviceTrustEvaluator:
    """Evaluate device trust status."""
    
    @staticmethod
    def evaluate_device_trust(device: Optional[Device]) -> Tuple[bool, int]:
        """
        Evaluate if a device should be trusted.
        
        Args:
            device: Device object
        
        Returns:
            Tuple of (is_trusted, confidence_score)
        """
        if not device:
            return False, 0
        
        score = 0
        
        # Explicitly trusted
        if device.is_trusted:
            score += 50
        
        # Recently seen
        if device.is_recently_seen(hours=7 * 24):  # Last 7 days
            score += 20
        
        # Very recently seen
        if device.is_recently_seen(hours=24):
            score += 15
        
        # Has valid attributes
        if device.os and device.browser:
            score += 15
        
        return score >= 50, score
    
    @staticmethod
    def should_require_additional_verification(
        device: Optional[Device],
        risk_score: int,
    ) -> bool:
        """
        Determine if additional verification is needed.
        
        Args:
            device: Device object
            risk_score: Current risk score
        
        Returns:
            True if additional verification needed
        """
        # Untrusted device
        if not device or not device.is_trusted:
            return True
        
        # High risk score
        if risk_score >= 60:
            return True
        
        # Device not seen in a while
        if not device.is_recently_seen(hours=30 * 24):  # 30 days
            return True
        
        return False
    
    @staticmethod
    def suggest_trust_action(device: Optional[Device]) -> Optional[str]:
        """
        Suggest action for device trust.
        
        Args:
            device: Device object
        
        Returns:
            Action string: 'trust', 'verify', 'block', or None
        """
        if not device:
            return "verify"  # New device - requires verification
        
        if device.is_trusted and device.is_recently_seen(hours=24):
            return None  # No action needed
        
        if device.is_recently_seen(hours=7 * 24):
            return "verify"  # Not recently used - re-verify
        
        if not device.is_recently_seen(hours=30 * 24):
            return "block"  # Dormant device - block by default
        
        return None
