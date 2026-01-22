# backend/devices/device_policy.py
"""Device-based access policies."""

from typing import Dict, Any, Optional
from database import Device


class DevicePolicy:
    """Device-based access control policies."""
    
    @staticmethod
    def check_device_policy(device: Optional[Device]) -> Dict[str, Any]:
        """
        Check device against access policies.
        
        Args:
            device: Device object
        
        Returns:
            Policy decision dictionary
        """
        if not device:
            return {
                "allowed": False,
                "reason": "Unknown device",
                "requires_mfa": True,
                "requires_verification": True,
            }
        
        decision = {
            "device_id": device.id,
            "device_name": device.device_name,
            "is_trusted": device.is_trusted,
            "requires_mfa": not device.is_trusted,
            "requires_verification": False,
        }
        
        # Untrusted devices need additional verification
        if not device.is_trusted:
            decision["requires_verification"] = True
            decision["reason"] = "Device not trusted"
        
        # Old devices need re-verification
        if not device.is_recently_seen(hours=30 * 24):
            decision["requires_verification"] = True
            decision["requires_mfa"] = True
            decision["reason"] = "Device not seen in 30 days"
        
        # New devices need verification
        if not device.is_recently_seen(hours=24 * 7):
            decision["requires_verification"] = True
            decision["requires_mfa"] = True
            decision["reason"] = "Device not recently used"
        
        return decision
    
    @staticmethod
    def get_resource_access_level(
        device: Optional[Device],
        resource_type: str,
    ) -> str:
        """
        Get device access level for resource type.
        
        Args:
            device: Device object
            resource_type: Type of resource ('sensitive', 'standard', 'public')
        
        Returns:
            Access level: 'FULL', 'LIMITED', 'DENIED'
        """
        if not device:
            # Unknown devices
            if resource_type == "sensitive":
                return "DENIED"
            elif resource_type == "standard":
                return "LIMITED"
            else:
                return "FULL"
        
        if device.is_trusted and device.is_recently_seen(hours=24):
            # Trusted recently-used devices get full access
            return "FULL"
        
        elif device.is_trusted:
            # Trusted but old devices get limited access
            if resource_type == "sensitive":
                return "LIMITED"
            else:
                return "FULL"
        
        else:
            # Untrusted devices
            if resource_type == "sensitive":
                return "DENIED"
            else:
                return "LIMITED"
