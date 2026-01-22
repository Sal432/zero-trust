# backend/security/anomaly_rules.py

from typing import Dict, Any, List
from datetime import datetime, timedelta

from database import db, AuditLog, AnomalyEvent, User


class AnomalyType:
    BRUTE_FORCE = "BRUTE_FORCE"
    GEO_IMPOSSIBLE_TRAVEL = "GEO_IMPOSSIBLE_TRAVEL"
    DEVICE_CHANGE = "DEVICE_CHANGE"
    UNUSUAL_TIME = "UNUSUAL_TIME"
    POLICY_VIOLATION = "POLICY_VIOLATION"


class AnomalyRulesEngine:
    """
    Rule-Based Anomaly Detection Engine

    Responsibilities:
    - Detect suspicious behaviors
    - Persist anomaly events
    - Feed Risk Engine
    """

    # =========================
    # Public API
    # =========================

    @staticmethod
    def evaluate_login(
        user: User,
        context: Dict[str, Any],
    ) -> List[AnomalyEvent]:
        anomalies: List[AnomalyEvent] = []

        if AnomalyRulesEngine._detect_brute_force(user):
            anomalies.append(
                AnomalyRulesEngine._record(
                    user,
                    AnomalyType.BRUTE_FORCE,
                    80,
                    "Multiple failed login attempts detected",
                )
            )

        if AnomalyRulesEngine._detect_unusual_time(user):
            anomalies.append(
                AnomalyRulesEngine._record(
                    user,
                    AnomalyType.UNUSUAL_TIME,
                    30,
                    "Login attempt at unusual time",
                )
            )

        if AnomalyRulesEngine._detect_device_change(user, context):
            anomalies.append(
                AnomalyRulesEngine._record(
                    user,
                    AnomalyType.DEVICE_CHANGE,
                    40,
                    "New or changed device detected",
                )
            )

        if AnomalyRulesEngine._detect_geo_anomaly(user, context):
            anomalies.append(
                AnomalyRulesEngine._record(
                    user,
                    AnomalyType.GEO_IMPOSSIBLE_TRAVEL,
                    60,
                    "Suspicious geo-location change detected",
                )
            )

        return anomalies

    # =========================
    # Detection Rules
    # =========================

    @staticmethod
    def _detect_brute_force(user: User) -> bool:
        return user.failed_login_attempts >= 5

    @staticmethod
    def _detect_unusual_time(user: User) -> bool:
        recent_logs = (
            AuditLog.query
            .filter_by(user_id=user.id)
            .order_by(AuditLog.timestamp.desc())
            .limit(10)
            .all()
        )

        if not recent_logs:
            return False

        hours = [log.timestamp.hour for log in recent_logs]
        avg_hour = sum(hours) / len(hours)
        current_hour = datetime.utcnow().hour

        return abs(current_hour - avg_hour) >= 6

    @staticmethod
    def _detect_device_change(user: User, context: Dict[str, Any]) -> bool:
        fingerprint = context.get("device_fingerprint")
        if not fingerprint:
            return False

        recent_logs = (
            AuditLog.query
            .filter_by(user_id=user.id)
            .order_by(AuditLog.timestamp.desc())
            .limit(3)
            .all()
        )

        for log in recent_logs:
            if log.resource and log.resource != fingerprint:
                return True

        return False

    @staticmethod
    def _detect_geo_anomaly(user: User, context: Dict[str, Any]) -> bool:
        geo = context.get("geo_location")
        if not geo:
            return False

        last_log = (
            AuditLog.query
            .filter_by(user_id=user.id)
            .order_by(AuditLog.timestamp.desc())
            .first()
        )

        if not last_log or not last_log.ip_address:
            return False

        return last_log.ip_address != geo

    # =========================
    # Persistence
    # =========================

    @staticmethod
    def _record(
        user: User,
        anomaly_type: str,
        risk_score: int,
        description: str,
    ) -> AnomalyEvent:
        event = AnomalyEvent(
            user_id=user.id,
            anomaly_type=anomaly_type,
            risk_score=risk_score,
            description=description,
        )
        db.session.add(event)
        db.session.commit()
        return event
