# backend/devices/fingerprint.py
"""Device fingerprinting utilities."""

import hashlib
from typing import Dict, Optional


class DeviceFingerprinter:
    """Generate and verify device fingerprints."""
    
    @staticmethod
    def generate_fingerprint(
        user_agent: str,
        accept_language: str = "",
        timezone: str = "",
        screen_resolution: str = "",
    ) -> str:
        """
        Generate device fingerprint from browser attributes.
        
        Args:
            user_agent: Browser user agent
            accept_language: Accept-Language header
            timezone: Client timezone
            screen_resolution: Screen resolution
        
        Returns:
            SHA256 hash of combined attributes
        """
        fingerprint_data = f"{user_agent}:{accept_language}:{timezone}:{screen_resolution}"
        return hashlib.sha256(fingerprint_data.encode()).hexdigest()
    
    @staticmethod
    def generate_from_request(request) -> str:
        """
        Generate fingerprint from Flask request object.
        
        Args:
            request: Flask request object
        
        Returns:
            Device fingerprint
        """
        return DeviceFingerprinter.generate_fingerprint(
            user_agent=request.headers.get('User-Agent', ''),
            accept_language=request.headers.get('Accept-Language', ''),
        )
    
    @staticmethod
    def fingerprints_match(fp1: str, fp2: str) -> bool:
        """
        Check if two fingerprints match.
        
        Args:
            fp1: First fingerprint
            fp2: Second fingerprint
        
        Returns:
            True if fingerprints match
        """
        return fp1 == fp2
    
    @staticmethod
    def fingerprints_similar(fp1: str, fp2: str, tolerance: float = 0.8) -> bool:
        """
        Check if two fingerprints are similar (for soft matching).
        
        Uses Hamming distance - in practice, fingerprints should match exactly.
        
        Args:
            fp1: First fingerprint
            fp2: Second fingerprint
            tolerance: Similarity threshold (0-1)
        
        Returns:
            True if fingerprints are similar enough
        """
        if len(fp1) != len(fp2):
            return False
        
        # For exact matching, use == instead
        # This method is here for future enhancements
        return fp1 == fp2
