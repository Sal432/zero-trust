# backend/security/threat_levels.py
"""Threat level classification and management."""

from enum import Enum
from typing import Dict, Any


class ThreatLevel(Enum):
    """Threat level enumeration."""
    
    CRITICAL = "CRITICAL"  # Risk score 80-100
    HIGH = "HIGH"          # Risk score 50-79
    MEDIUM = "MEDIUM"      # Risk score 30-49
    LOW = "LOW"            # Risk score 10-29
    MINIMAL = "MINIMAL"    # Risk score 0-9


class ThreatLevelManager:
    """Manage threat levels and responses."""
    
    THREAT_THRESHOLDS = {
        ThreatLevel.CRITICAL: 80,
        ThreatLevel.HIGH: 50,
        ThreatLevel.MEDIUM: 30,
        ThreatLevel.LOW: 10,
        ThreatLevel.MINIMAL: 0,
    }
    
    THREAT_RESPONSES = {
        ThreatLevel.CRITICAL: {
            "action": "DENY",
            "notification": "Account locked due to critical threat",
            "require_mfa": True,
            "reset_sessions": True,
            "lock_account_hours": 24,
        },
        ThreatLevel.HIGH: {
            "action": "REQUIRE_MFA",
            "notification": "Unusual activity detected, MFA required",
            "require_mfa": True,
            "reset_sessions": False,
            "lock_account_hours": 0,
        },
        ThreatLevel.MEDIUM: {
            "action": "ALLOW",
            "notification": "Increased monitoring enabled",
            "require_mfa": False,
            "reset_sessions": False,
            "lock_account_hours": 0,
        },
        ThreatLevel.LOW: {
            "action": "ALLOW",
            "notification": None,
            "require_mfa": False,
            "reset_sessions": False,
            "lock_account_hours": 0,
        },
        ThreatLevel.MINIMAL: {
            "action": "ALLOW",
            "notification": None,
            "require_mfa": False,
            "reset_sessions": False,
            "lock_account_hours": 0,
        },
    }
    
    @staticmethod
    def get_threat_level(risk_score: int) -> ThreatLevel:
        """
        Get threat level for a risk score.
        
        Args:
            risk_score: Risk score (0-100)
        
        Returns:
            ThreatLevel
        """
        for level, threshold in sorted(
            ThreatLevelManager.THREAT_THRESHOLDS.items(),
            key=lambda x: x[1],
            reverse=True,
        ):
            if risk_score >= threshold:
                return level
        
        return ThreatLevel.MINIMAL
    
    @staticmethod
    def get_response(risk_score: int) -> Dict[str, Any]:
        """
        Get recommended response for a risk score.
        
        Args:
            risk_score: Risk score (0-100)
        
        Returns:
            Dictionary with response actions
        """
        level = ThreatLevelManager.get_threat_level(risk_score)
        response = ThreatLevelManager.THREAT_RESPONSES[level]
        
        return {
            "threat_level": level.value,
            "risk_score": risk_score,
            **response,
        }
    
    @staticmethod
    def should_block_access(risk_score: int) -> bool:
        """
        Determine if access should be blocked.
        
        Args:
            risk_score: Risk score (0-100)
        
        Returns:
            True if access should be blocked
        """
        level = ThreatLevelManager.get_threat_level(risk_score)
        return level == ThreatLevel.CRITICAL
    
    @staticmethod
    def should_require_mfa(risk_score: int) -> bool:
        """
        Determine if MFA should be required.
        
        Args:
            risk_score: Risk score (0-100)
        
        Returns:
            True if MFA should be required
        """
        level = ThreatLevelManager.get_threat_level(risk_score)
        return level in [ThreatLevel.CRITICAL, ThreatLevel.HIGH]
