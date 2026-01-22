# backend/utils/crypto.py
"""Cryptographic utilities for secure operations."""

import secrets
import hashlib
import hmac
from typing import Tuple


class CryptoUtils:
    """Cryptography utilities."""
    
    @staticmethod
    def generate_secure_token(length: int = 32) -> str:
        """
        Generate a cryptographically secure random token.
        
        Args:
            length: Length of the token in bytes
        
        Returns:
            Hex-encoded random token
        """
        return secrets.token_hex(length)
    
    @staticmethod
    def generate_device_fingerprint(
        user_agent: str,
        ip_address: str,
        accept_language: str = "",
    ) -> str:
        """
        Generate a device fingerprint from browser/device attributes.
        
        Args:
            user_agent: Browser user agent string
            ip_address: Client IP address
            accept_language: Accept-Language header value
        
        Returns:
            SHA256 hash of the combined attributes
        """
        fingerprint_data = f"{user_agent}:{ip_address}:{accept_language}"
        return hashlib.sha256(fingerprint_data.encode()).hexdigest()
    
    @staticmethod
    def hash_value(value: str, algorithm: str = "sha256") -> str:
        """
        Hash a value using the specified algorithm.
        
        Args:
            value: Value to hash
            algorithm: Hash algorithm (sha256, sha512, md5)
        
        Returns:
            Hex-encoded hash
        """
        if algorithm == "sha256":
            return hashlib.sha256(value.encode()).hexdigest()
        elif algorithm == "sha512":
            return hashlib.sha512(value.encode()).hexdigest()
        elif algorithm == "md5":
            return hashlib.md5(value.encode()).hexdigest()
        else:
            return hashlib.sha256(value.encode()).hexdigest()
    
    @staticmethod
    def verify_hmac(
        value: str,
        signature: str,
        secret: str,
        algorithm: str = "sha256",
    ) -> bool:
        """
        Verify HMAC signature.
        
        Args:
            value: Original value
            signature: Signature to verify
            secret: Secret key used to create signature
            algorithm: Hash algorithm
        
        Returns:
            True if signature is valid
        """
        expected_signature = hmac.new(
            secret.encode(),
            value.encode(),
            getattr(hashlib, algorithm),
        ).hexdigest()
        return hmac.compare_digest(signature, expected_signature)
    
    @staticmethod
    def generate_challenge_response_pair() -> Tuple[str, str]:
        """
        Generate a challenge-response pair for authentication.
        
        Returns:
            Tuple of (challenge, expected_response)
        """
        challenge = CryptoUtils.generate_secure_token(16)
        response = CryptoUtils.hash_value(challenge, "sha256")
        return challenge, response
