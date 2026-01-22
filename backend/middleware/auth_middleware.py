# backend/middleware/auth_middleware.py
"""Authentication and authorization middleware."""

from functools import wraps
from flask import request, jsonify
from typing import Optional, Callable, Any

from auth.token_service import TokenService
from database import db, User


def require_token(f: Callable) -> Callable:
    """
    Decorator to require valid JWT token in Authorization header.
    
    Usage:
        @app.route('/protected')
        @require_token
        def protected_route():
            pass
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({"error": "Missing Authorization header"}), 401
        
        try:
            # Expected format: "Bearer <token>"
            parts = auth_header.split()
            if len(parts) != 2 or parts[0].lower() != 'bearer':
                return jsonify({"error": "Invalid Authorization header format"}), 401
            
            token = parts[1]
            payload = TokenService.verify_token(token)
            
            if not payload:
                return jsonify({"error": "Invalid or expired token"}), 401
            
            # Attach user to request context
            request.user_id = payload.get('user_id')
            request.session_id = payload.get('session_id')
            
            return f(*args, **kwargs)
        
        except Exception as e:
            return jsonify({"error": f"Token validation failed: {str(e)}"}), 401
    
    return decorated_function


def require_role(allowed_roles: list) -> Callable:
    """
    Decorator to require specific user role.
    
    Usage:
        @app.route('/admin')
        @require_token
        @require_role(['admin'])
        def admin_route():
            pass
    """
    def decorator(f: Callable) -> Callable:
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not hasattr(request, 'user_id'):
                return jsonify({"error": "Not authenticated"}), 401
            
            user = User.query.get(request.user_id)
            
            if not user:
                return jsonify({"error": "User not found"}), 404
            
            if user.role not in allowed_roles:
                return jsonify({"error": "Insufficient permissions"}), 403
            
            return f(*args, **kwargs)
        
        return decorated_function
    
    return decorator


def extract_context(f: Callable) -> Callable:
    """
    Decorator to extract Zero Trust context from request.
    
    Adds to request:
    - client_ip: Client IP address
    - user_agent: User agent string
    - device_fingerprint: Device fingerprint (if provided)
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        request.client_ip = request.remote_addr
        request.user_agent = request.headers.get('User-Agent', '')
        request.device_fingerprint = request.headers.get('X-Device-Fingerprint')
        
        return f(*args, **kwargs)
    
    return decorated_function
