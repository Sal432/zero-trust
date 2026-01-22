# backend/security/geo_ip.py
"""Geolocation and IP address utilities."""

from typing import Optional, Dict, Any


class GeoIPService:
    """Geolocation service for IP address analysis."""
    
    # Mock geolocation database - in production, use MaxMind GeoIP2 or similar
    MOCK_GEO_DATA = {
        "192.168.1.1": {"country": "US", "city": "Local", "continent": "NA"},
        "8.8.8.8": {"country": "US", "city": "Mountain View", "continent": "NA"},
        "1.1.1.1": {"country": "AU", "city": "Sydney", "continent": "OC"},
    }
    
    @staticmethod
    def get_location(ip_address: str) -> Optional[Dict[str, str]]:
        """
        Get geolocation information for an IP address.
        
        Args:
            ip_address: IP address to lookup
        
        Returns:
            Dictionary with country, city, continent or None if not found
        """
        # In production, call actual GeoIP API
        if ip_address in GeoIPService.MOCK_GEO_DATA:
            return GeoIPService.MOCK_GEO_DATA[ip_address]
        
        # Return generic location for unknown IPs
        return {
            "country": "Unknown",
            "city": "Unknown",
            "continent": "Unknown",
        }
    
    @staticmethod
    def is_vpn_or_proxy(ip_address: str) -> bool:
        """
        Check if IP address is likely from a VPN or proxy.
        
        Args:
            ip_address: IP address to check
        
        Returns:
            True if likely VPN/proxy
        """
        # In production, use dedicated VPN detection service
        vpn_indicators = ["vpn", "proxy", "tor"]
        location = GeoIPService.get_location(ip_address)
        
        if location and location.get("country") == "Unknown":
            return True
        
        return False
    
    @staticmethod
    def calculate_travel_risk(
        previous_location: Optional[str],
        current_location: str,
        time_difference_hours: float,
    ) -> int:
        """
        Calculate risk score for impossible travel distance.
        
        Args:
            previous_location: Previous location identifier
            current_location: Current location identifier
            time_difference_hours: Hours between locations
        
        Returns:
            Risk score (0-100)
        """
        if not previous_location or previous_location == current_location:
            return 0
        
        # Rough calculation: max speed 900 km/h (max commercial flight speed)
        # If distance > max_distance in time, flag as anomaly
        max_distance = 900 * time_difference_hours  # km
        
        # Simplified: if different location and less than 1 hour, high risk
        if time_difference_hours < 1:
            return 75
        elif time_difference_hours < 4:
            return 40
        else:
            return 0
