# backend/api/zerotrust_routes.py
"""
REAL Zero Trust evaluation API routes
NOT FAKE. NOT SIMULATED.
Every decision is based on REAL calculated risk, REAL device state, REAL audit logs.
"""

from fastapi import APIRouter, HTTPException, status, Header
from typing import Optional, Dict, Any, List
from pydantic import BaseModel
from datetime import datetime

try:
    from database import (
        get_user_collection,
        ObjectId,
    )
    from auth.token_service import get_user_id_from_token
    from security.real_risk_engine import RealRiskEngine
    from security.real_access_decision_engine import RealAccessDecisionEngine
    from security.real_device_trust_service import RealDeviceTrustService
except ImportError:
    from ..database import (
        get_user_collection,
        ObjectId,
    )
    from ..auth.token_service import get_user_id_from_token
    from ..security.real_risk_engine import RealRiskEngine
    from ..security.real_access_decision_engine import RealAccessDecisionEngine
    from ..security.real_device_trust_service import RealDeviceTrustService

router = APIRouter(prefix="/api/zerotrust", tags=["zerotrust"])


# Schemas
class AccessEvaluationRequest(BaseModel):
    """Access evaluation request"""
    resource: str
    action: str
    device_id: Optional[str] = None
    ip_address: Optional[str] = None


class RiskAssessmentResponse(BaseModel):
    """REAL risk assessment response"""
    decision: str  # "ALLOW", "DENY", "CHALLENGE"
    risk_score: float
    trust_score: float
    risk_level: str
    reason: str
    requires_mfa: bool
    request_id: str


class RiskScoreResponse(BaseModel):
    """REAL risk score response for dashboard"""
    risk_score: float
    trust_score: float
    risk_level: str
    critical_events: int
    trusted_devices: int
    total_devices: int
    recent_activity: int
    last_updated: datetime


class AccessLogEntry(BaseModel):
    """REAL access log entry from database"""
    id: str
    timestamp: str
    decision: str
    resource: str
    action: str
    risk_score: float
    trust_score: float
    reason: str


def get_user_id_from_header(authorization: Optional[str]) -> str:
    """Extract user ID from Authorization header"""
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authorization header",
        )

    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header",
        )

    user_id = get_user_id_from_token(parts[1])
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )

    return user_id


@router.post("/evaluate", response_model=RiskAssessmentResponse)
async def evaluate_access(
    request: AccessEvaluationRequest,
    authorization: Optional[str] = Header(None),
    x_forwarded_for: Optional[str] = Header(None),
):
    """
    REAL Access Evaluation
    Returns ACTUAL decision based on REAL risk calculation
    Decision is logged to database for audit trail
    """
    user_id = get_user_id_from_header(authorization)

    # Verify user exists
    user = get_user_collection().find_one({"_id": ObjectId(user_id)})
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Extract IP address
    ip_address = x_forwarded_for or "unknown"
    if x_forwarded_for:
        ip_address = x_forwarded_for.split(",")[0].strip()

    # REAL decision from REAL engine
    decision = RealAccessDecisionEngine.evaluate_access(
        user_id=user_id,
        resource=request.resource,
        action=request.action,
        device_id=request.device_id,
        ip_address=ip_address,
    )

    return RiskAssessmentResponse(**decision)


@router.get("/risk-score", response_model=RiskScoreResponse)
async def get_risk_score(authorization: Optional[str] = Header(None)):
    """
    REAL Risk Score
    Calculated from ACTUAL database events, NOT simulated
    """
    user_id = get_user_id_from_header(authorization)

    # Verify user exists
    user = get_user_collection().find_one({"_id": ObjectId(user_id)})
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Get REAL risk summary from database
    summary = RealRiskEngine.get_user_risk_summary(user_id)

    return RiskScoreResponse(
        risk_score=summary["risk_score"],
        trust_score=summary["trust_score"],
        risk_level=summary["risk_level"],
        critical_events=summary["critical_events"],
        trusted_devices=summary["trusted_devices"],
        total_devices=summary["total_devices"],
        recent_activity=summary["recent_activity"],
        last_updated=summary["last_updated"],
    )


@router.get("/access-log")
async def get_access_log(
    authorization: Optional[str] = Header(None),
    limit: int = 50,
):
    """
    REAL Access Log
    Retrieved from database, NOT generated
    """
    user_id = get_user_id_from_header(authorization)

    # Verify user exists
    user = get_user_collection().find_one({"_id": ObjectId(user_id)})
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Get REAL access history from database
    entries = RealAccessDecisionEngine.get_access_history(user_id, limit)

    return {
        "entries": entries,
        "total": len(entries),
    }


@router.get("/stats")
async def get_access_stats(authorization: Optional[str] = Header(None)):
    """Get REAL access statistics"""
    user_id = get_user_id_from_header(authorization)

    # Verify user exists
    user = get_user_collection().find_one({"_id": ObjectId(user_id)})
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Get REAL stats from database
    stats = RealAccessDecisionEngine.get_access_statistics(user_id)

    return stats

