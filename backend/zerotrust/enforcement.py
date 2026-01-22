# backend/zerotrust/enforcement.py
"""Enforce Zero Trust decisions and policies."""

from typing import Dict, Any
from datetime import datetime
from database import db, User, UserSession
from log.audit_logger import AuditLogger


class EnforcementEngine:
    """Enforce Zero Trust policy decisions."""
    
    @staticmethod
    def enforce_allow(
        user_id: int,
        resource: str,
        action: str,
        context: Dict[str, Any],
    ) -> None:
        """
        Log and enforce ALLOW decision.
        
        Args:
            user_id: User ID
            resource: Resource accessed
            action: Action performed
            context: Request context
        """
        AuditLogger.log_access(
            user_id=user_id,
            resource=resource,
            action=action,
            status="ALLOWED",
            ip_address=context.get("ip_address"),
            user_agent=context.get("user_agent"),
        )
    
    @staticmethod
    def enforce_deny(
        user_id: int,
        resource: str,
        action: str,
        reason: str,
        context: Dict[str, Any],
    ) -> None:
        """
        Log and enforce DENY decision.
        
        Args:
            user_id: User ID
            resource: Resource accessed
            action: Action performed
            reason: Reason for denial
            context: Request context
        """
        AuditLogger.log_access(
            user_id=user_id,
            resource=resource,
            action=action,
            status="DENIED",
            ip_address=context.get("ip_address"),
            user_agent=context.get("user_agent"),
        )
        
        # Could trigger additional actions here:
        # - Send security alert to user
        # - Increment suspicious activity counter
        # - Notify security team if repeated
    
    @staticmethod
    def enforce_require_mfa(
        user_id: int,
        resource: str,
        action: str,
        reason: str,
        context: Dict[str, Any],
    ) -> None:
        """
        Log and enforce REQUIRE_MFA decision.
        
        Args:
            user_id: User ID
            resource: Resource accessed
            action: Action performed
            reason: Reason MFA is required
            context: Request context
        """
        AuditLogger.log_access(
            user_id=user_id,
            resource=resource,
            action=action,
            status="MFA_REQUIRED",
            ip_address=context.get("ip_address"),
            user_agent=context.get("user_agent"),
        )
    
    @staticmethod
    def revoke_sessions(user_id: int, reason: str = None) -> int:
        """
        Revoke all sessions for a user.
        
        Args:
            user_id: User ID
            reason: Reason for revocation
        
        Returns:
            Number of sessions revoked
        """
        sessions = UserSession.query.filter_by(
            user_id=user_id,
            is_active=True,
        ).all()
        
        count = len(sessions)
        
        for session in sessions:
            session.invalidate()
        
        db.session.commit()
        
        if reason:
            AuditLogger.log_access(
                user_id=user_id,
                resource="sessions",
                action="REVOKE_ALL",
                status="SUCCESS",
                ip_address=None,
                user_agent=None,
            )
        
        return count
    
    @staticmethod
    def lock_account(user_id: int, hours: int = 24, reason: str = None) -> bool:
        """
        Lock a user account.
        
        Args:
            user_id: User ID
            hours: Lock duration in hours
            reason: Reason for lock
        
        Returns:
            True if account was locked
        """
        user = User.query.get(user_id)
        if not user:
            return False
        
        from datetime import timedelta
        user.locked_until = datetime.utcnow() + timedelta(hours=hours)
        db.session.commit()
        
        # Revoke all sessions
        EnforcementEngine.revoke_sessions(user_id, reason)
        
        AuditLogger.log_access(
            user_id=user_id,
            resource="account",
            action="LOCK",
            status="SUCCESS",
            ip_address=None,
            user_agent=None,
        )
        
        return True
    
    @staticmethod
    def unlock_account(user_id: int) -> bool:
        """
        Unlock a user account.
        
        Args:
            user_id: User ID
        
        Returns:
            True if account was unlocked
        """
        user = User.query.get(user_id)
        if not user:
            return False
        
        user.reset_failed_attempts()
        
        AuditLogger.log_access(
            user_id=user_id,
            resource="account",
            action="UNLOCK",
            status="SUCCESS",
            ip_address=None,
            user_agent=None,
        )
        
        return True
