# backend/zerotrust/decision_engine.py

from typing import Dict, Any
from enum import Enum
from datetime import datetime

from database import User
from authorization.access_control import (
    AccessControlEngine,
    AccessRequest,
    PolicyDecision,
)
from security.risk_engine import RiskEngine
from devices.device_manager import DeviceManager


class ZeroTrustDecision(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_MFA = "REQUIRE_MFA"


class ZeroTrustDecisionEngine:
    """
    Zero Trust Policy Decision Engine (ZT-PDP)

    Combines:
    - Identity (User)
    - Device Trust
    - Risk Score
    - Access Policies (RBAC + ABAC)
    """

    @staticmethod
    def decide(
        user: User,
        resource: str,
        action: str,
        context: Dict[str, Any],
    ) -> ZeroTrustDecision:
        """
        Main decision entry point
        """

        # =========================
        # Step 1: Device Evaluation
        # =========================
        device_trusted = DeviceManager.is_device_trusted(
            user=user,
            fingerprint=context.get("device_fingerprint"),
        )

        # =========================
        # Step 2: Risk Evaluation
        # =========================
        risk_score = RiskEngine.calculate_risk(
            user=user,
            ip_address=context.get("ip_address"),
            geo_location=context.get("geo_location"),
            device_trusted=device_trusted,
            timestamp=datetime.utcnow(),
        )

        # =========================
        # Step 3: Build Access Request
        # =========================
        access_request = AccessRequest(
            user=user,
            resource=resource,
            action=action,
            device_trusted=device_trusted,
            ip_address=context.get("ip_address"),
            geo_location=context.get("geo_location"),
            risk_score=risk_score,
            extra={
                "user_agent": context.get("user_agent"),
            },
        )

        # =========================
        # Step 4: Policy Evaluation
        # =========================
        policy_decision = AccessControlEngine.evaluate(access_request)

        # =========================
        # Step 5: Final Zero Trust Decision
        # =========================
        if policy_decision == PolicyDecision.DENY:
            return ZeroTrustDecision.DENY

        if policy_decision == PolicyDecision.REQUIRE_MFA:
            return ZeroTrustDecision.REQUIRE_MFA

        # Adaptive Zero Trust Logic
        if risk_score >= 80:
            return ZeroTrustDecision.DENY

        if risk_score >= 50:
            return ZeroTrustDecision.REQUIRE_MFA

        return ZeroTrustDecision.ALLOW
