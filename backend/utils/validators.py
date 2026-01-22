# backend/utils/validators.py
"""Input validation utilities."""

import re
from typing import Optional, Tuple


class Validators:
    """Input validation utilities."""
    
    EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    IP_REGEX = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    USERNAME_REGEX = re.compile(r'^[a-zA-Z0-9_]{3,32}$')
    
    @staticmethod
    def validate_email(email: str) -> Tuple[bool, Optional[str]]:
        """
        Validate email address.
        
        Args:
            email: Email address to validate
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not email:
            return False, "Email is required"
        if len(email) > 255:
            return False, "Email is too long"
        if not Validators.EMAIL_REGEX.match(email):
            return False, "Invalid email format"
        return True, None
    
    @staticmethod
    def validate_username(username: str) -> Tuple[bool, Optional[str]]:
        """
        Validate username format.
        
        Args:
            username: Username to validate
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not username:
            return False, "Username is required"
        if not Validators.USERNAME_REGEX.match(username):
            return False, "Username must be 3-32 alphanumeric characters or underscore"
        return True, None
    
    @staticmethod
    def validate_password(password: str) -> Tuple[bool, Optional[str]]:
        """
        Validate password strength.
        
        Args:
            password: Password to validate
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not password:
            return False, "Password is required"
        if len(password) < 8:
            return False, "Password must be at least 8 characters"
        if len(password) > 128:
            return False, "Password is too long"
        
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)
        
        if not (has_upper and has_lower and has_digit):
            return False, "Password must contain uppercase, lowercase, and numbers"
        
        return True, None
    
    @staticmethod
    def validate_ip_address(ip: str) -> Tuple[bool, Optional[str]]:
        """
        Validate IP address format.
        
        Args:
            ip: IP address to validate
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not ip:
            return False, "IP address is required"
        
        if not Validators.IP_REGEX.match(ip):
            return False, "Invalid IP address format"
        
        parts = ip.split('.')
        for part in parts:
            if int(part) > 255:
                return False, "Invalid IP address: octet > 255"
        
        return True, None
    
    @staticmethod
    def validate_mfa_code(code: str) -> Tuple[bool, Optional[str]]:
        """
        Validate MFA code format (6 digits).
        
        Args:
            code: MFA code to validate
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not code:
            return False, "MFA code is required"
        if len(code) != 6 or not code.isdigit():
            return False, "MFA code must be 6 digits"
        return True, None
    
    @staticmethod
    def validate_url(url: str) -> Tuple[bool, Optional[str]]:
        """
        Validate URL format.
        
        Args:
            url: URL to validate
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        if not url:
            return False, "URL is required"
        if not url.startswith(('http://', 'https://')):
            return False, "URL must start with http:// or https://"
        return True, None
