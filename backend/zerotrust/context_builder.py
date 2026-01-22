# backend/zerotrust/context_builder.py
"""Build complete Zero Trust evaluation context."""

from typing import Dict, Any
from datetime import datetime
from database import User, Device
from security.behavior_analysis import BehaviorAnalyzer
from security.geo_ip import GeoIPService


class ContextBuilder:
    """Build comprehensive Zero Trust context."""
    
    @staticmethod
    def build_context(
        user: User,
        ip_address: str,
        device_fingerprint: str = None,
        user_agent: str = None,
        geo_location: str = None,
    ) -> Dict[str, Any]:
        """
        Build complete context for Zero Trust decision.
        
        Args:
            user: User object
            ip_address: Client IP address
            device_fingerprint: Device fingerprint
            user_agent: Client user agent
            geo_location: Geolocation string
        
        Returns:
            Comprehensive context dictionary
        """
        context = {
            "user": {
                "id": user.id,
                "username": user.username,
                "role": user.role,
                "is_active": user.is_active,
                "is_locked": user.is_locked(),
                "failed_attempts": user.failed_login_attempts,
            },
            "request": {
                "ip_address": ip_address,
                "user_agent": user_agent,
                "timestamp": datetime.utcnow().isoformat(),
            },
            "device": ContextBuilder._get_device_context(user, device_fingerprint),
            "behavior": ContextBuilder._get_behavior_context(user, ip_address),
            "location": ContextBuilder._get_location_context(ip_address, geo_location),
        }
        
        return context
    
    @staticmethod
    def _get_device_context(user: User, device_fingerprint: str = None) -> Dict[str, Any]:
        """Build device context."""
        device = None
        if device_fingerprint:
            device = Device.query.filter_by(
                user_id=user.id,
                fingerprint=device_fingerprint,
            ).first()
        
        return {
            "fingerprint": device_fingerprint,
            "is_registered": device is not None,
            "is_trusted": device.is_trusted if device else False,
            "is_recently_seen": device.is_recently_seen() if device else False,
            "device_count": len(user.devices),
            "trusted_device_count": len(user.get_trusted_devices()),
        }
    
    @staticmethod
    def _get_behavior_context(user: User, ip_address: str) -> Dict[str, Any]:
        """Build behavior analysis context."""
        login_hour = datetime.utcnow().hour
        
        return {
            "is_unusual_login_time": BehaviorAnalyzer.is_unusual_login_time(
                user.id,
                login_hour,
            ),
            "is_unusual_ip": BehaviorAnalyzer.is_unusual_ip(user.id, ip_address),
            "login_anomaly_score": BehaviorAnalyzer.calculate_login_anomaly_score(
                user.id,
                ip_address,
                login_hour,
            ),
            "typical_login_hours": BehaviorAnalyzer.get_typical_login_hours(user.id),
            "typical_ips": BehaviorAnalyzer.get_typical_ip_addresses(user.id, limit=5),
        }
    
    @staticmethod
    def _get_location_context(ip_address: str, geo_location: str = None) -> Dict[str, Any]:
        """Build geolocation context."""
        location = GeoIPService.get_location(ip_address)
        
        return {
            "ip_address": ip_address,
            "country": location.get("country"),
            "city": location.get("city"),
            "continent": location.get("continent"),
            "is_vpn_or_proxy": GeoIPService.is_vpn_or_proxy(ip_address),
            "provided_location": geo_location,
        }
