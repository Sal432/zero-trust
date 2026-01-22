# backend/middleware/zerotrust_guard.py
"""Zero Trust access control middleware."""

from functools import wraps
from flask import request, jsonify
from typing import Callable

from zerotrust.decision_engine import ZeroTrustDecisionEngine
from database import db, User
from log.audit_logger import AuditLogger


def zerotrust_protect(resource: str, action: str) -> Callable:
    """
    Decorator to protect endpoints with Zero Trust policy decision.
    
    Evaluates:
    - User identity
    - Device trust
    - Risk score
    - Access policies
    
    Usage:
        @app.route('/api/data')
        @require_token
        @zerotrust_protect('data', 'read')
        def get_data():
            pass
    """
    def decorator(f: Callable) -> Callable:
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # Verify user is authenticated
            if not hasattr(request, 'user_id'):
                return jsonify({"error": "Not authenticated"}), 401
            
            user = User.query.get(request.user_id)
            if not user:
                return jsonify({"error": "User not found"}), 404
            
            # Build Zero Trust context
            context = {
                "device_fingerprint": request.headers.get('X-Device-Fingerprint'),
                "ip_address": request.remote_addr,
                "geo_location": request.headers.get('X-Geo-Location'),
                "user_agent": request.headers.get('User-Agent'),
            }
            
            # Get Zero Trust decision
            decision = ZeroTrustDecisionEngine.decide(
                user=user,
                resource=resource,
                action=action,
                context=context,
            )
            
            # Log the access attempt
            from zerotrust.decision_engine import ZeroTrustDecision
            status = "ALLOWED" if decision == ZeroTrustDecision.ALLOW else "DENIED"
            
            AuditLogger.log_access(
                user_id=user.id,
                resource=resource,
                action=action,
                status=status,
                ip_address=context.get("ip_address"),
                user_agent=context.get("user_agent"),
            )
            
            # Apply decision
            if decision == ZeroTrustDecision.DENY:
                return jsonify({"error": "Access denied by Zero Trust policy"}), 403
            
            if decision == ZeroTrustDecision.REQUIRE_MFA:
                return jsonify({
                    "error": "MFA required",
                    "mfa_required": True,
                }), 403
            
            # Access granted
            request.zerotrust_decision = decision
            return f(*args, **kwargs)
        
        return decorated_function
    
    return decorator
