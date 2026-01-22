# backend/middleware/rate_limit.py
"""Rate limiting middleware for API protection."""

from functools import wraps
from flask import request, jsonify
from typing import Callable, Dict, Tuple
from datetime import datetime, timedelta
from collections import defaultdict

# In-memory rate limiter (for production, use Redis)
_rate_limit_store: Dict[str, list] = defaultdict(list)


class RateLimiter:
    """Rate limiter for protecting APIs."""
    
    @staticmethod
    def _get_client_key(identifier: str = None) -> str:
        """Get rate limit key for client."""
        if identifier:
            return identifier
        return request.remote_addr
    
    @staticmethod
    def _cleanup_old_requests(key: str, window_seconds: int):
        """Remove requests outside the time window."""
        cutoff_time = datetime.utcnow() - timedelta(seconds=window_seconds)
        _rate_limit_store[key] = [
            req_time for req_time in _rate_limit_store[key]
            if req_time > cutoff_time
        ]
    
    @staticmethod
    def is_allowed(
        identifier: str = None,
        max_requests: int = 100,
        window_seconds: int = 60,
    ) -> Tuple[bool, Dict]:
        """
        Check if request is within rate limit.
        
        Args:
            identifier: Unique identifier for the client (default: IP address)
            max_requests: Maximum requests allowed
            window_seconds: Time window in seconds
        
        Returns:
            Tuple of (is_allowed, info_dict)
        """
        key = RateLimiter._get_client_key(identifier)
        
        # Clean up old requests
        RateLimiter._cleanup_old_requests(key, window_seconds)
        
        # Get current request count
        current_count = len(_rate_limit_store[key])
        
        # Check if limit exceeded
        if current_count >= max_requests:
            return False, {
                "limit": max_requests,
                "current": current_count,
                "reset_in_seconds": window_seconds,
            }
        
        # Record this request
        _rate_limit_store[key].append(datetime.utcnow())
        
        return True, {
            "limit": max_requests,
            "current": current_count + 1,
            "remaining": max_requests - current_count - 1,
        }


def rate_limit(max_requests: int = 100, window_seconds: int = 60) -> Callable:
    """
    Decorator to apply rate limiting to endpoints.
    
    Usage:
        @app.route('/api/login', methods=['POST'])
        @rate_limit(max_requests=5, window_seconds=300)  # 5 requests per 5 minutes
        def login():
            pass
    
    Args:
        max_requests: Maximum requests allowed in time window
        window_seconds: Time window in seconds
    """
    def decorator(f: Callable) -> Callable:
        @wraps(f)
        def decorated_function(*args, **kwargs):
            is_allowed, info = RateLimiter.is_allowed(
                max_requests=max_requests,
                window_seconds=window_seconds,
            )
            
            if not is_allowed:
                return jsonify({
                    "error": "Rate limit exceeded",
                    "retry_after_seconds": info["reset_in_seconds"],
                }), 429
            
            return f(*args, **kwargs)
        
        return decorated_function
    
    return decorator


def rate_limit_per_user(max_requests: int = 100, window_seconds: int = 60) -> Callable:
    """
    Decorator to apply per-user rate limiting.
    
    Requires authenticated request with user_id.
    """
    def decorator(f: Callable) -> Callable:
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not hasattr(request, 'user_id'):
                return jsonify({"error": "Not authenticated"}), 401
            
            is_allowed, info = RateLimiter.is_allowed(
                identifier=f"user_{request.user_id}",
                max_requests=max_requests,
                window_seconds=window_seconds,
            )
            
            if not is_allowed:
                return jsonify({
                    "error": "Rate limit exceeded",
                    "retry_after_seconds": info["reset_in_seconds"],
                }), 429
            
            return f(*args, **kwargs)
        
        return decorated_function
    
    return decorator
