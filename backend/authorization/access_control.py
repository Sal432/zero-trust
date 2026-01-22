# backend/authorization/access_control.py

from typing import Dict, List, Optional, Any
from datetime import datetime

from database import db, AccessPolicy, User, AuditLog


class PolicyDecision:
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_MFA = "REQUIRE_MFA"


class AccessRequest:
    """
    Normalized access request context
    """

    def __init__(
        self,
        user: User,
        resource: str,
        action: str,
        device_trusted: bool = False,
        ip_address: Optional[str] = None,
        geo_location: Optional[str] = None,
        risk_score: int = 0,
        extra: Optional[Dict[str, Any]] = None,
    ):
        self.user = user
        self.resource = resource
        self.action = action
        self.device_trusted = device_trusted
        self.ip_address = ip_address
        self.geo_location = geo_location
        self.risk_score = risk_score
        self.extra = extra or {}
        self.timestamp = datetime.utcnow()


class AccessControlEngine:
    """
    Enterprise-grade Policy Decision Point (PDP)
    - RBAC
    - ABAC (context-aware)
    - Deny precedence
    - Wildcards
    - Audit logging
    """

    # =========================
    # Public API
    # =========================

    @staticmethod
    def evaluate(request: AccessRequest) -> str:
        if not AccessControlEngine._basic_user_validation(request.user):
            AccessControlEngine._audit(request, PolicyDecision.DENY, "invalid_user")
            return PolicyDecision.DENY

        policies = AccessControlEngine._load_policies(request.user)

        if not policies:
            AccessControlEngine._audit(request, PolicyDecision.DENY, "no_policy")
            return PolicyDecision.DENY

        decision = PolicyDecision.DENY

        for policy in policies:
            if not AccessControlEngine._match_policy(policy, request):
                continue

            if policy.effect == "deny":
                AccessControlEngine._audit(
                    request, PolicyDecision.DENY, "explicit_deny"
                )
                return PolicyDecision.DENY

            if policy.effect == "allow":
                decision = PolicyDecision.ALLOW

            if policy.effect == "mfa":
                decision = PolicyDecision.REQUIRE_MFA

        AccessControlEngine._audit(request, decision, "policy_evaluated")
        return decision

    # =========================
    # Policy Loading
    # =========================

    @staticmethod
    def _load_policies(user: User) -> List[AccessPolicy]:
        if user.role == "admin":
            return [
                AccessPolicy(
                    role="admin",
                    resource="*",
                    action="*",
                    allow=True,
                )
            ]

        return AccessPolicy.query.filter_by(role=user.role).all()

    # =========================
    # Policy Matching
    # =========================

    @staticmethod
    def _match_policy(policy: AccessPolicy, request: AccessRequest) -> bool:
        if not AccessControlEngine._match_value(policy.resource, request.resource):
            return False

        if not AccessControlEngine._match_value(policy.action, request.action):
            return False

        return AccessControlEngine._evaluate_conditions(policy, request)

    @staticmethod
    def _match_value(policy_value: str, request_value: str) -> bool:
        if policy_value == "*":
            return True
        return policy_value == request_value

    # =========================
    # ABAC / Conditions
    # =========================

    @staticmethod
    def _evaluate_conditions(policy: AccessPolicy, request: AccessRequest) -> bool:
        """
        Context-aware rules:
        - Device trust
        - Risk score
        - Geo
        - Time
        """

        # Device trust enforcement
        if request.device_trusted is False and policy.require_trusted_device:
            return False

        # Risk score enforcement
        if request.risk_score > policy.max_risk_score:
            return False

        # Geo restriction
        if policy.allowed_countries:
            if request.geo_location not in policy.allowed_countries:
                return False

        # Time-based access
        if policy.allowed_hours:
            current_hour = request.timestamp.hour
            if current_hour not in policy.allowed_hours:
                return False

        return True

    # =========================
    # User Validation
    # =========================

    @staticmethod
    def _basic_user_validation(user: User) -> bool:
        if not user:
            return False
        if not user.is_active:
            return False
        if user.is_deleted:
            return False
        if user.locked_until and user.locked_until > datetime.utcnow():
            return False
        return True

    # =========================
    # Audit Logging
    # =========================

    @staticmethod
    def _audit(
        request: AccessRequest,
        decision: str,
        reason: str,
    ):
        log = AuditLog(
            user_id=request.user.id if request.user else None,
            action=request.action,
            resource=request.resource,
            status=decision,
            ip_address=request.ip_address,
            user_agent=request.extra.get("user_agent"),
        )
        db.session.add(log)
        db.session.commit()
