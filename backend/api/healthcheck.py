# backend/api/healthcheck.py
"""Health check endpoints."""

from flask import Blueprint, jsonify
from database import db

health_bp = Blueprint('health', __name__, url_prefix='/health')


@health_bp.route('/live', methods=['GET'])
def liveness():
    """Liveness probe - application is running."""
    return jsonify({
        "status": "alive",
        "service": "zero-trust-platform",
    }), 200


@health_bp.route('/ready', methods=['GET'])
def readiness():
    """Readiness probe - application is ready to serve requests."""
    try:
        # Check database connectivity
        db.session.execute("SELECT 1")
        
        return jsonify({
            "status": "ready",
            "service": "zero-trust-platform",
            "database": "connected",
        }), 200
    
    except Exception as e:
        return jsonify({
            "status": "unhealthy",
            "service": "zero-trust-platform",
            "database": "disconnected",
            "error": str(e),
        }), 503
