# backend/security/risk_engine.py

from typing import Optional
from datetime import datetime, timedelta

from database import db, AuditLog, AnomalyEvent, User


class RiskFactors:
    HIGH = 80
    MEDIUM = 50
    LOW = 20


class RiskEngine:
    """
    Adaptive Risk Scoring Engine

    Signals:
    - Failed logins
    - Device trust
    - Geo anomalies
    - Time anomalies
    - Historical behavior
    """

    @staticmethod
    def calculate_risk(
        user: User,
        ip_address: Optional[str],
        geo_location: Optional[str],
        device_trusted: bool,
        timestamp: datetime,
    ) -> int:
        risk_score = 0

        # =========================
        # Identity-based Risk
        # =========================
        if user.failed_login_attempts >= 3:
            risk_score += 30

        if user.locked_until and user.locked_until > timestamp:
            risk_score += 100

        # =========================
        # Device-based Risk
        # =========================
        if not device_trusted:
            risk_score += 25

        # =========================
        # Geo-based Risk
        # =========================
        last_geo = RiskEngine._get_last_geo(user)
        if last_geo and geo_location and last_geo != geo_location:
            risk_score += 20

        # =========================
        # Time-based Risk
        # =========================
        if RiskEngine._is_unusual_time(user, timestamp):
            risk_score += 15

        # =========================
        # Historical Anomalies
        # =========================
        anomaly_count = AnomalyEvent.query.filter_by(user_id=user.id).count()
        if anomaly_count > 5:
            risk_score += 20

        # =========================
        # Normalize & Cap
        # =========================
        return min(risk_score, 100)

    # =========================
    # Helpers
    # =========================

    @staticmethod
    def _get_last_geo(user: User) -> Optional[str]:
        last_log = (
            AuditLog.query
            .filter_by(user_id=user.id)
            .order_by(AuditLog.timestamp.desc())
            .first()
        )
        return last_log.ip_address if last_log else None

    @staticmethod
    def _is_unusual_time(user: User, timestamp: datetime) -> bool:
        last_logs = (
            AuditLog.query
            .filter_by(user_id=user.id)
            .order_by(AuditLog.timestamp.desc())
            .limit(5)
            .all()
        )

        if not last_logs:
            return False

        hours = [log.timestamp.hour for log in last_logs]
        avg_hour = sum(hours) / len(hours)

        return abs(timestamp.hour - avg_hour) >= 6
