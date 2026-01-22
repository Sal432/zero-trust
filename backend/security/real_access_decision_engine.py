"""
Real Access Decision Engine
CRITICAL: Actual access control decisions based on:
- Real risk scores (NOT simulated)
- Device trust (from database)
- Policy rules (from database)
- Historical behavior
"""

from datetime import datetime, timedelta
from typing import Dict, Any, Optional
try:
    from database import (
        get_access_requests_collection,
        get_device_collection,
        get_user_collection,
        get_risk_events_collection,
        ObjectId,
    )
    from security.real_risk_engine import RealRiskEngine
except ImportError:
    from ..database import (
        get_access_requests_collection,
        get_device_collection,
        get_user_collection,
        get_risk_events_collection,
        ObjectId,
    )
    from .real_risk_engine import RealRiskEngine


class RealAccessDecisionEngine:
    """
    Production Access Decision Engine
    Makes REAL access control decisions based on REAL data
    Every decision is logged to database for audit trail
    """
    
    @staticmethod
    def evaluate_access(
        user_id: str,
        resource: str,
        action: str,
        device_id: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        REAL ACCESS DECISION - NOT SIMULATED
        
        Returns decision with:
        - decision: ALLOW, DENY, CHALLENGE
        - risk_score: REAL calculated score
        - trust_score: REAL calculated score
        - reason: Why this decision was made
        - requires_mfa: Whether MFA is required
        """
        
        # Get current risk score (REAL CALCULATION)
        risk_score, risk_level, factors = RealRiskEngine.calculate_real_risk_score(
            user_id, device_id, ip_address
        )
        trust_score = RealRiskEngine.calculate_trust_score(risk_score)
        
        decision = "ALLOW"  # Default
        requires_mfa = False
        reasons = []
        
        # RULE 1: CRITICAL RISK = AUTO DENY
        if risk_score >= 80:
            decision = "DENY"
            reasons.append("Critical risk level detected")
        
        # RULE 2: HIGH RISK = CHALLENGE (require MFA)
        elif risk_score >= 60:
            decision = "CHALLENGE"
            requires_mfa = True
            reasons.append("High risk level - MFA required")
        
        # RULE 3: MEDIUM RISK + UNTRUSTED DEVICE = CHALLENGE
        elif risk_score >= 40:
            device_is_trusted = False
            if device_id:
                try:
                    device = get_device_collection().find_one({
                        "_id": ObjectId(device_id),
                        "user_id": user_id
                    })
                    device_is_trusted = device and device.get("is_trusted", False)
                except:
                    pass
            
            if not device_is_trusted:
                decision = "CHALLENGE"
                requires_mfa = True
                reasons.append("Medium risk with untrusted device - MFA required")
        
        # RULE 4: Check for policy violations (e.g., admin actions from user account)
        user = get_user_collection().find_one({"_id": ObjectId(user_id)})
        if user:
            user_role = user.get("role", "user")
            
            # Admin resources require admin role
            if resource.startswith("/api/admin/") and user_role != "admin":
                decision = "DENY"
                reasons.append("Insufficient permissions for admin resource")
            
            # System resources require higher trust
            if resource.startswith("/api/system/"):
                if risk_score >= 40:
                    decision = "DENY"
                    reasons.append("System resource access denied at current risk level")
        
        # RULE 5: Rapid access attempts (potential attack)
        recent_access_count = get_access_requests_collection().count_documents({
            "user_id": user_id,
            "created_at": {"$gte": datetime.utcnow() - timedelta(minutes=5)},
            "decision": {"$in": ["DENY", "CHALLENGE"]}
        })
        if recent_access_count > 5:
            decision = "DENY"
            reasons.append("Too many access attempts in short time")
            RealRiskEngine.record_risk_event(
                user_id=user_id,
                event_type="rate_limit_exceeded",
                severity="high",
                description="Rapid access attempts detected",
                ip_address=ip_address or "unknown",
                resource=resource,
            )
        
        # Record the access request (REAL AUDIT LOG)
        access_request_doc = {
            "user_id": user_id,
            "resource": resource,
            "action": action,
            "device_id": device_id,
            "ip_address": ip_address or "unknown",
            "decision": decision,
            "risk_score": risk_score,
            "trust_score": trust_score,
            "reason": " | ".join(reasons) if reasons else "Routine access",
            "requires_mfa": requires_mfa,
            "risk_factors": factors,
            "created_at": datetime.utcnow(),
            "decided_at": datetime.utcnow(),
        }
        
        result = get_access_requests_collection().insert_one(access_request_doc)
        
        # If denied, record security event
        if decision == "DENY":
            RealRiskEngine.record_risk_event(
                user_id=user_id,
                event_type="access_denied",
                severity="high",
                description=f"Access to {resource} denied",
                ip_address=ip_address or "unknown",
                device_id=device_id,
                resource=resource,
                action=action,
            )
        
        return {
            "decision": decision,
            "risk_score": round(risk_score, 2),
            "trust_score": round(trust_score, 2),
            "risk_level": risk_level,
            "requires_mfa": requires_mfa,
            "reason": " | ".join(reasons) if reasons else "Access allowed",
            "request_id": str(result.inserted_id),
            "timestamp": datetime.utcnow().isoformat(),
        }
    
    @staticmethod
    def get_access_history(user_id: str, limit: int = 50) -> list:
        """Get REAL access request history from database"""
        requests = list(
            get_access_requests_collection()
            .find({"user_id": user_id})
            .sort("created_at", -1)
            .limit(limit)
        )
        
        return [{
            "id": str(r["_id"]),
            "timestamp": r["created_at"].isoformat(),
            "resource": r.get("resource", "unknown"),
            "action": r.get("action", "unknown"),
            "decision": r.get("decision", "UNKNOWN"),
            "risk_score": r.get("risk_score", 0),
            "trust_score": r.get("trust_score", 100),
            "reason": r.get("reason", ""),
            "device_id": r.get("device_id"),
        } for r in requests]
    
    @staticmethod
    def get_access_statistics(user_id: str) -> Dict[str, Any]:
        """Get REAL access statistics"""
        all_requests = list(get_access_requests_collection().find({"user_id": user_id}))
        
        allowed = sum(1 for r in all_requests if r.get("decision") == "ALLOW")
        denied = sum(1 for r in all_requests if r.get("decision") == "DENY")
        challenged = sum(1 for r in all_requests if r.get("decision") == "CHALLENGE")
        
        avg_risk = sum(r.get("risk_score", 0) for r in all_requests) / len(all_requests) if all_requests else 0
        avg_trust = sum(r.get("trust_score", 100) for r in all_requests) / len(all_requests) if all_requests else 100
        
        return {
            "total_requests": len(all_requests),
            "allowed": allowed,
            "denied": denied,
            "challenged": challenged,
            "average_risk_score": round(avg_risk, 2),
            "average_trust_score": round(avg_trust, 2),
            "allow_rate": round(allowed / len(all_requests) * 100, 1) if all_requests else 0,
            "deny_rate": round(denied / len(all_requests) * 100, 1) if all_requests else 0,
        }
