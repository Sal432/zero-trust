# backend/audit/audit_logger.py

from typing import Optional, Dict, Any
from datetime import datetime
import json

from database import db, AuditLog, User


class AuditStatus:
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    DENIED = "DENIED"
    WARNING = "WARNING"


class AuditLogger:
    """
    Centralized Audit Logging Engine

    Responsibilities:
    - Security events logging
    - Access decisions logging
    - Authentication & authorization trails
    - Compliance-ready audit records
    """

    @staticmethod
    def log(
        *,
        user: Optional[User],
        action: str,
        resource: str,
        status: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AuditLog:
        log_entry = AuditLog(
            user_id=user.id if user else None,
            action=action,
            resource=resource,
            status=status,
            ip_address=ip_address,
            user_agent=user_agent,
            timestamp=datetime.utcnow(),
        )

        db.session.add(log_entry)
        db.session.commit()

        return log_entry

    # =========================
    # Specialized Helpers
    # =========================

    @staticmethod
    def log_login_success(
        user: User,
        ip_address: str,
        user_agent: str,
    ):
        return AuditLogger.log(
            user=user,
            action="LOGIN_SUCCESS",
            resource="auth",
            status=AuditStatus.SUCCESS,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    @staticmethod
    def log_login_failure(
        user: Optional[User],
        ip_address: str,
        user_agent: str,
        reason: str,
    ):
        return AuditLogger.log(
            user=user,
            action="LOGIN_FAILURE",
            resource="auth",
            status=AuditStatus.FAILURE,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"reason": reason},
        )

    @staticmethod
    def log_access_decision(
        user: User,
        resource: str,
        action: str,
        decision: str,
        ip_address: Optional[str] = None,
    ):
        return AuditLogger.log(
            user=user,
            action=action,
            resource=resource,
            status=decision,
            ip_address=ip_address,
        )
